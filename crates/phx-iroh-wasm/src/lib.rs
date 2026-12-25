use std::collections::HashMap;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use iroh::address_lookup::PkarrResolver;
use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey, Watcher};
use iroh_tickets::endpoint::EndpointTicket;
use js_sys::Uint8Array;
use tokio::sync::{Mutex, Notify};
use wasm_bindgen::prelude::*;

const MAX_POOLED_CONNS: usize = 64;
const MAX_READ_CHUNK: usize = 64 * 1024;
const MAX_WRITE_CHUNK: usize = 1024 * 1024;
const MAX_ALPN_LEN: usize = 64;
const MAX_HANDSHAKE_LEN: usize = 256;

#[wasm_bindgen(start)]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}

fn js_err(msg: impl std::fmt::Display) -> JsError {
    JsError::new(&msg.to_string())
}

fn parse_endpoint_target(raw: &str) -> Result<EndpointAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Iroh target ticket or EndpointId is empty".into());
    }
    if trimmed.len() > 2048 {
        return Err("Iroh target ticket exceeds 2048 characters".into());
    }
    if let Ok(ticket) = EndpointTicket::from_str(trimmed) {
        return Ok(ticket.endpoint_addr().clone());
    }
    if let Ok(id) = EndpointId::from_str(trimmed) {
        return Ok(EndpointAddr::new(id));
    }
    Err("Invalid Iroh EndpointTicket or EndpointId".into())
}

fn parse_secret_key_hex(raw: &str) -> Result<SecretKey, String> {
    let trimmed = raw.trim();
    if !trimmed.is_ascii()
        || trimmed.len() != 64
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("Secret key hex must be exactly 64 ASCII hex digits".into());
    }
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let pair = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| "Secret key contains invalid hex characters".to_string())?;
    }
    Ok(SecretKey::from_bytes(&bytes))
}

#[wasm_bindgen]
pub fn validate_iroh_target(raw: &str) -> Result<String, JsError> {
    let addr = parse_endpoint_target(raw).map_err(js_err)?;
    Ok(addr.id.to_string())
}

#[wasm_bindgen]
pub struct PhxIrohNode {
    endpoint: Endpoint,
    pool: Arc<Mutex<HashMap<(EndpointId, Vec<u8>), Connection>>>,
}

#[wasm_bindgen]
impl PhxIrohNode {
    pub async fn spawn(
        relay_url: Option<String>,
        secret_key_hex: Option<String>,
    ) -> Result<PhxIrohNode, JsError> {
        // Dial-only endpoint configuration. Omits PkarrPublisher so this browser
        // tab never publishes its ephemeral EndpointId to dns.iroh.link, while
        // keeping PkarrResolver so bare 64-hex peer EndpointIds still resolve.
        let mut builder = Endpoint::builder(presets::Minimal)
            .address_lookup(PkarrResolver::n0_dns())
            .relay_mode(RelayMode::Default);
        if let Some(ref raw_relay) = relay_url {
            let trimmed = raw_relay.trim();
            if !trimmed.is_empty() {
                let parsed: RelayUrl = trimmed
                    .parse()
                    .map_err(|e| js_err(format!("Invalid Iroh relay URL ({e})")))?;
                if parsed.scheme() != "https" {
                    return Err(js_err("Iroh relay URL must use https"));
                }
                builder = builder.relay_mode(RelayMode::Custom(RelayMap::from(parsed)));
            }
        }
        if let Some(ref raw_key) = secret_key_hex {
            let trimmed = raw_key.trim();
            if !trimmed.is_empty() {
                let sk = parse_secret_key_hex(trimmed).map_err(js_err)?;
                builder = builder.secret_key(sk);
            }
        }
        let endpoint = builder
            .bind()
            .await
            .map_err(|e| js_err(format!("Failed to bind Iroh endpoint ({e})")))?;
        Ok(PhxIrohNode {
            endpoint,
            pool: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    // Watches home_relay_status directly so closing the endpoint resolves cleanly
    // instead of parking forever in Endpoint::online()'s std::future::pending().
    pub async fn wait_online(&self) -> Option<String> {
        let mut watcher = self.endpoint.home_relay_status();
        let mut statuses = watcher.get();
        loop {
            if statuses.iter().any(|s| s.is_connected()) {
                return self.relay_url();
            }
            match watcher.updated().await {
                Ok(next) => statuses = next,
                Err(_) => return None,
            }
        }
    }

    pub fn endpoint_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    pub fn relay_url(&self) -> Option<String> {
        self.endpoint
            .addr()
            .relay_urls()
            .next()
            .map(|u| u.to_string())
    }

    pub async fn open_stream(
        &self,
        target: String,
        alpn: String,
        handshake: Option<Uint8Array>,
    ) -> Result<PhxIrohStream, JsError> {
        let addr = parse_endpoint_target(&target).map_err(js_err)?;
        let alpn_bytes = alpn.as_bytes();
        if alpn_bytes.is_empty() || alpn_bytes.len() > MAX_ALPN_LEN {
            return Err(js_err("ALPN must be 1 to 64 bytes"));
        }
        let hs_bytes: Option<Vec<u8>> = handshake.map(|u| u.to_vec());
        if let Some(ref hs) = hs_bytes {
            if hs.len() > MAX_HANDSHAKE_LEN {
                return Err(js_err("Handshake exceeds maximum size"));
            }
        }

        let key = (addr.id, alpn_bytes.to_vec());
        let (mut send, recv) = self.open_bi_pooled(key, addr, alpn_bytes).await?;

        if let Some(hs) = hs_bytes {
            if !hs.is_empty() {
                if let Err(e) = send.write_all(&hs).await {
                    let _ = send.reset(0u32.into());
                    return Err(js_err(format!("Iroh handshake write failed ({e})")));
                }
            }
        }

        Ok(PhxIrohStream {
            send: Arc::new(Mutex::new(Some(send))),
            recv: Arc::new(Mutex::new(Some(recv))),
            cancelled: Arc::new(AtomicBool::new(false)),
            cancel_notify: Arc::new(Notify::new()),
        })
    }

    pub async fn close(&self) {
        let conns: Vec<Connection> = {
            let mut map = self.pool.lock().await;
            map.drain().map(|(_, c)| c).collect()
        };
        for c in conns {
            c.close(0u32.into(), b"closed");
        }
        self.endpoint.close().await;
    }
}

impl PhxIrohNode {
    async fn open_bi_pooled(
        &self,
        key: (EndpointId, Vec<u8>),
        addr: EndpointAddr,
        alpn: &[u8],
    ) -> Result<(SendStream, RecvStream), JsError> {
        let cached = {
            let mut map = self.pool.lock().await;
            map.retain(|_, c| c.close_reason().is_none());
            map.get(&key).cloned()
        };

        if let Some(conn) = cached {
            if let Ok(pair) = conn.open_bi().await {
                return Ok(pair);
            }
            let failed_id = conn.stable_id();
            let mut map = self.pool.lock().await;
            if map.get(&key).is_some_and(|c| c.stable_id() == failed_id) {
                map.remove(&key);
            }
        }

        let conn = self
            .endpoint
            .connect(addr, alpn)
            .await
            .map_err(|e| js_err(format!("Iroh connect failed ({e})")))?;

        {
            let mut map = self.pool.lock().await;
            map.retain(|_, c| c.close_reason().is_none());
            if map.len() >= MAX_POOLED_CONNS {
                if let Some(evict_key) = map.keys().next().cloned() {
                    // Drop handle without closing so active streams drain cleanly
                    map.remove(&evict_key);
                }
            }
            map.insert(key, conn.clone());
        }

        conn.open_bi()
            .await
            .map_err(|e| js_err(format!("Iroh open_bi failed ({e})")))
    }
}

#[wasm_bindgen]
pub struct PhxIrohStream {
    send: Arc<Mutex<Option<SendStream>>>,
    recv: Arc<Mutex<Option<RecvStream>>>,
    cancelled: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
}

#[wasm_bindgen]
impl PhxIrohStream {
    pub async fn write(&self, data: Uint8Array) -> Result<(), JsError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(js_err("Iroh stream aborted"));
        }
        let len = data.length() as usize;
        if len == 0 {
            return Ok(());
        }
        if len > MAX_WRITE_CHUNK {
            return Err(js_err("Iroh write chunk exceeds 1 MiB limit"));
        }
        let bytes = data.to_vec();
        let mut guard = self.send.lock().await;
        if self.cancelled.load(Ordering::Acquire) {
            if let Some(mut s) = guard.take() {
                let _ = s.reset(0u32.into());
            }
            return Err(js_err("Iroh stream aborted"));
        }
        let send = guard
            .as_mut()
            .ok_or_else(|| js_err("Iroh stream send side already closed"))?;
        tokio::select! {
            biased;
            _ = self.cancel_notify.notified() => {
                if let Some(mut s) = guard.take() {
                    let _ = s.reset(0u32.into());
                }
                Err(js_err("Iroh stream aborted"))
            }
            res = send.write_all(&bytes) => {
                if let Err(e) = res {
                    if let Some(mut s) = guard.take() {
                        let _ = s.reset(0u32.into());
                    }
                    Err(js_err(format!("Iroh write failed ({e})")))
                } else {
                    Ok(())
                }
            }
        }
    }

    pub async fn finish(&self) -> Result<(), JsError> {
        let mut guard = self.send.lock().await;
        if let Some(mut send) = guard.take() {
            if self.cancelled.load(Ordering::Acquire) {
                let _ = send.reset(0u32.into());
                return Ok(());
            }
            send.finish()
                .map_err(|e| js_err(format!("Iroh finish failed ({e})")))?;
        }
        Ok(())
    }

    pub async fn read(&self, max_bytes: usize) -> Result<JsValue, JsError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Ok(JsValue::UNDEFINED);
        }
        let cap = max_bytes.clamp(1, MAX_READ_CHUNK);
        let mut guard = self.recv.lock().await;
        if self.cancelled.load(Ordering::Acquire) {
            if let Some(mut r) = guard.take() {
                let _ = r.stop(0u32.into());
            }
            return Ok(JsValue::UNDEFINED);
        }
        let Some(recv) = guard.as_mut() else {
            return Ok(JsValue::UNDEFINED);
        };
        let mut buf = vec![0u8; cap];
        tokio::select! {
            biased;
            _ = self.cancel_notify.notified() => {
                if let Some(mut r) = guard.take() {
                    let _ = r.stop(0u32.into());
                }
                Ok(JsValue::UNDEFINED)
            }
            res = recv.read(&mut buf) => {
                match res {
                    Ok(Some(n)) => {
                        let out = Uint8Array::new_with_length(n as u32);
                        out.copy_from(&buf[..n]);
                        Ok(out.into())
                    }
                    Ok(None) => {
                        *guard = None;
                        Ok(JsValue::UNDEFINED)
                    }
                    Err(e) => {
                        *guard = None;
                        Err(js_err(format!("Iroh read failed ({e})")))
                    }
                }
            }
        }
    }

    pub fn abort(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
        if let Ok(mut guard) = self.send.try_lock() {
            if let Some(mut send) = guard.take() {
                let _ = send.reset(0u32.into());
            }
        }
        if let Ok(mut guard) = self.recv.try_lock() {
            if let Some(mut recv) = guard.take() {
                let _ = recv.stop(0u32.into());
            }
        }
    }
}

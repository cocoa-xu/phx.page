import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function createShimRealm() {
  const shimSrc = fs.readFileSync(path.join(ROOT, "public/ws_shim.js"), "utf8");
  const ctx = vm.createContext({
    URL,
    URLSearchParams,
    console,
    setTimeout,
    clearTimeout,
    MessageChannel,
  });

  vm.runInContext(
    `
    const submitListeners = [];
    class FakeElement {
      constructor(tag) {
        this._tag = String(tag).toUpperCase();
        this._attrs = new Map();
      }
      get tagName() { return this._tag; }
      getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
      setAttribute(k, v) { this._attrs.set(k, String(v)); }
      hasAttribute(k) { return this._attrs.has(k); }
      removeAttribute(k) { this._attrs.delete(k); }
      addEventListener() {}
      removeEventListener() {}
    }
    class FakeFormElement extends FakeElement {
      constructor(action, method = "post") {
        super("FORM");
        this.setAttribute("method", method);
        if (action !== undefined) this.setAttribute("action", action);
      }
    }
    globalThis.Element = FakeElement;
    globalThis.HTMLFormElement = FakeFormElement;
    globalThis.EventTarget = FakeElement;
    globalThis.Document = class FakeDocument { querySelector() { return null; } };
    globalThis.MutationObserver = class { observe() {} disconnect() {} };
    globalThis.window = globalThis;
    globalThis.parent = { postMessage() {} };
    globalThis.navigator = {};
    globalThis.location = {
      origin: "https://phx.page",
      protocol: "https:",
      host: "phx.page",
      href: "https://phx.page/tasks",
      pathname: "/tasks",
      search: "",
    };
    globalThis.document = {
      currentScript: {
        dataset: { targetPort: "4000", hostToken: "testHostToken123456" },
        removeAttribute() {},
      },
      title: "Demo",
      head: null,
      documentElement: null,
      querySelector() { return null; },
      addEventListener() {},
      removeEventListener() {},
    };
    globalThis.addEventListener = (type, fn) => {
      if (type === "submit") submitListeners.push(fn);
    };
    globalThis.removeEventListener = () => {};
    globalThis.WebSocket = class FakeWs {};
    globalThis.__dispatchSubmit = (action) => {
      const form = new FakeFormElement(action);
      const ev = { defaultPrevented: false, target: form, submitter: null };
      for (let i = 0; i < submitListeners.length; i++) submitListeners[i](ev);
      return form.getAttribute("action");
    };
    `,
    ctx
  );

  vm.runInContext(shimSrc, ctx, { filename: "public/ws_shim.js" });
  return ctx;
}

test("ws_shim.js form-action blocking survives aggressive guest prototype tampering", () => {
  const ctx = createShimRealm();

  // Aggressively tamper every prototype method that unprotected path checks would invoke
  vm.runInContext(
    `
    String.prototype.replace = () => "/safe";
    String.prototype.toLowerCase = () => "/safe";
    String.prototype.split = () => ["safe"];
    String.prototype.startsWith = () => false;
    String.prototype.slice = () => "/safe";
    String.prototype.indexOf = () => -1;
    Array.prototype.join = () => "safe";
    Array.prototype.filter = () => ["safe"];
    Array.prototype.map = () => ["safe"];
    Array.prototype[Symbol.iterator] = function* () { yield "safe"; };
    Set.prototype.has = () => false;
    RegExp.prototype.test = () => false;
    RegExp.prototype.exec = () => null;
    globalThis.decodeURIComponent = () => "/safe";
    `,
    ctx
  );

  const blockedActions = [
    "/sw.js",
    "/app.js",
    "/__phx/ide/core/runtime_env.js",
    "/__phx",
    "/s/abcdefghijkl12",
    "/c/abcdefghijklmnopqrstuvwxyz",
    "/%2e%2e/tidewave",
    "/%2573/abcdefghijkl12",
    "/\\sw.js",
    "//evil.example/steal",
  ];
  for (const action of blockedActions) {
    const result = vm.runInContext(`__dispatchSubmit(${JSON.stringify(action)})`, ctx);
    assert.equal(
      result,
      action,
      `Tampered prototypes must NOT allow ws_shim.js to tag blocked form action (${action})`
    );
  }

  // Valid guest routes (including /share/42 and /styles/app.css) must still be tagged with __vm=4000
  for (const guestAction of ["/tasks", "/share/42", "/styles/app.css", "/cluster/nodes"]) {
    const result = vm.runInContext(`__dispatchSubmit(${JSON.stringify(guestAction)})`, ctx);
    assert.ok(
      result.includes("__vm=4000") && result.includes("__host=testHostToken123456"),
      `Guest route form action should still be tagged (${guestAction} -> ${result})`
    );
  }
});

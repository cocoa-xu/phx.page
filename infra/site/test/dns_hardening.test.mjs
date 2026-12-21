import test from "node:test";
import assert from "node:assert/strict";
import {
  CLOUDFLARE_API_BASE,
  CLOUDFLARE_CAA_RECORDS,
  CLOUDFLARE_DOH_ENDPOINT,
  DESIRED_DMARC,
  DESIRED_NULL_DKIM,
  DESIRED_SPF,
  USAGE_TEXT,
  applyPlan,
  listDnsRecords,
  lookupZone,
  normalizeDomain,
  parseArgs,
  planZoneChanges,
  runHardening,
  validatePslPr,
  verifyZoneDns,
} from "../apply_dns_hardening.mjs";

const TEST_TOKEN = "cf-unit-test-placeholder-token";

function createMockCloudflareApi({ zones = [], recordsByZone = {}, pageSize = 100 } = {}) {
  const requests = [];
  let nextId = 1000;
  const store = new Map();

  for (const zone of zones) {
    const initial = Array.isArray(recordsByZone[zone.id])
      ? recordsByZone[zone.id].map((r) => structuredClone(r))
      : [];
    store.set(zone.id, initial);
  }

  async function fetchImpl(urlString, init = {}) {
    const url = new URL(urlString);
    const method = (init.method || "GET").toUpperCase();
    const body = init.body ? JSON.parse(init.body) : null;
    requests.push({ method, url: urlString, pathname: url.pathname, search: url.search, body });

    if (method === "GET" && url.pathname === "/client/v4/zones") {
      const nameFilter = (url.searchParams.get("name") || "").toLowerCase();
      const matched = zones.filter((z) => z.name.toLowerCase() === nameFilter);
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          result: matched,
          result_info: { page: 1, per_page: 50, total_pages: 1, count: matched.length },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    const listMatch = url.pathname.match(/^\/client\/v4\/zones\/([^/]+)\/dns_records$/);
    if (listMatch && method === "GET") {
      const zoneId = decodeURIComponent(listMatch[1]);
      const all = store.get(zoneId) || [];
      const page = Number(url.searchParams.get("page") || "1");
      const perPage = Math.min(Number(url.searchParams.get("per_page") || pageSize), pageSize);
      const totalPages = Math.max(1, Math.ceil(all.length / perPage));
      const start = (page - 1) * perPage;
      const slice = all.slice(start, start + perPage);
      return new Response(
        JSON.stringify({
          success: true,
          errors: [],
          result: slice,
          result_info: { page, per_page: perPage, total_pages: totalPages, count: slice.length },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    if (listMatch && method === "POST") {
      const zoneId = decodeURIComponent(listMatch[1]);
      const all = store.get(zoneId);
      assert.ok(all, `Unknown mock zoneId (${zoneId})`);
      nextId += 1;
      const created = { id: `rec-${nextId}`, ...structuredClone(body) };
      if (created.type === "CAA" && created.data) {
        created.content = `${created.data.flags} ${created.data.tag} "${created.data.value}"`;
      }
      all.push(created);
      return new Response(
        JSON.stringify({ success: true, errors: [], result: created }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    const patchMatch = url.pathname.match(/^\/client\/v4\/zones\/([^/]+)\/dns_records\/([^/]+)$/);
    if (patchMatch && method === "PATCH") {
      const zoneId = decodeURIComponent(patchMatch[1]);
      const recordId = decodeURIComponent(patchMatch[2]);
      const all = store.get(zoneId) || [];
      const idx = all.findIndex((r) => r.id === recordId);
      assert.notEqual(idx, -1, `Unknown mock recordId (${recordId})`);
      const updated = { ...all[idx], ...structuredClone(body), id: recordId };
      all[idx] = updated;
      return new Response(
        JSON.stringify({ success: true, errors: [], result: updated }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }

    return new Response(
      JSON.stringify({ success: false, errors: [{ code: 404, message: "Not found" }] }),
      { status: 404, headers: { "Content-Type": "application/json" } }
    );
  }

  return { fetchImpl, requests, store };
}

function createMockDoh(answersByKey) {
  const requests = [];
  async function fetchImpl(urlString, init = {}) {
    const url = new URL(urlString);
    const name = (url.searchParams.get("name") || "").toLowerCase();
    const type = (url.searchParams.get("type") || "").toUpperCase();
    requests.push({ url: urlString, name, type, headers: init.headers || {} });
    const entry = answersByKey[`${name}|${type}`];
    if (!entry) {
      return new Response(
        JSON.stringify({ Status: 3, Question: [{ name, type }], Authority: [] }),
        { status: 200, headers: { "Content-Type": "application/dns-json" } }
      );
    }
    return new Response(
      JSON.stringify({
        Status: entry.status ?? 0,
        Question: [{ name, type }],
        Answer: entry.answers ?? [],
      }),
      { status: 200, headers: { "Content-Type": "application/dns-json" } }
    );
  }
  return { fetchImpl, requests };
}

test("parseArgs defaults to phx.page and phx.direct in dry-run mode", () => {
  const parsed = parseArgs([], {});
  assert.equal(parsed.help, false);
  assert.equal(parsed.apply, false);
  assert.equal(parsed.dryRun, true);
  assert.equal(parsed.verify, false);
  assert.equal(parsed.forceNullMx, false);
  assert.equal(parsed.siteDomain, "phx.page");
  assert.equal(parsed.clusterDomain, "phx.direct");
  assert.deepEqual(parsed.domains, ["phx.page", "phx.direct"]);
  assert.equal(parsed.pslPr, null);
});

test("parseArgs supports custom domains, env defaults, none skips, and --domains", () => {
  const custom = parseArgs(
    ["--site-domain", "EXAMPLE.ORG", "--cluster-domain=apps.example.net", "--apply"],
    {}
  );
  assert.equal(custom.apply, true);
  assert.equal(custom.dryRun, false);
  assert.equal(custom.siteDomain, "example.org");
  assert.equal(custom.clusterDomain, "apps.example.net");
  assert.deepEqual(custom.domains, ["example.org", "apps.example.net"]);

  const fromEnv = parseArgs([], {
    PHX_SITE_DOMAIN: "site.example.org",
    PHX_CLUSTER_DOMAIN: "none",
  });
  assert.equal(fromEnv.siteDomain, "site.example.org");
  assert.equal(fromEnv.clusterDomain, null);
  assert.deepEqual(fromEnv.domains, ["site.example.org"]);

  const viaList = parseArgs(["--domains", "alpha.example.org, beta.example.net, alpha.example.org"], {});
  assert.deepEqual(viaList.domains, ["alpha.example.org", "beta.example.net"]);
  assert.equal(viaList.siteDomain, null);
  assert.equal(viaList.clusterDomain, null);

  assert.throws(() => parseArgs(["--site-domain", "none", "--cluster-domain", "none"], {}));
  assert.throws(() => parseArgs(["--apply", "--dry-run"], {}));
  assert.throws(() => parseArgs(["--apply", "--verify"], {}));
  assert.throws(() => parseArgs(["--dry-run", "--verify"], {}));
  assert.throws(() => parseArgs(["--unknown-flag"], {}));
  assert.throws(() => parseArgs(["--site-domain"], {}));
});

test("normalizeDomain enforces strict DNS label validation", () => {
  assert.equal(normalizeDomain("PHX.PAGE"), "phx.page");
  assert.equal(normalizeDomain("apps.example-1.net"), "apps.example-1.net");
  assert.equal(normalizeDomain("a.b"), "a.b");

  for (const invalid of [
    "",
    "phx.page.",
    ".phx.page",
    "localhost",
    "bad_label.example.org",
    "-bad.example.org",
    "bad-.example.org",
    "phx.page\n",
    "phx\u0000.page",
    "phx .page",
    `${"a".repeat(64)}.example.org`,
  ]) {
    assert.throws(() => normalizeDomain(invalid), `Expected invalid domain (${JSON.stringify(invalid)})`);
  }
});

test("CLOUDFLARE_CAA_RECORDS defines exact 6 Universal SSL CAA tuples", () => {
  assert.equal(CLOUDFLARE_CAA_RECORDS.length, 6);
  const expected = [
    { flags: 0, tag: "issue", value: "letsencrypt.org" },
    { flags: 0, tag: "issue", value: "pki.goog; cansignhttpexchanges=yes" },
    { flags: 0, tag: "issue", value: "ssl.com" },
    { flags: 0, tag: "issuewild", value: "letsencrypt.org" },
    { flags: 0, tag: "issuewild", value: "pki.goog; cansignhttpexchanges=yes" },
    { flags: 0, tag: "issuewild", value: "ssl.com" },
  ];
  assert.deepEqual(CLOUDFLARE_CAA_RECORDS, expected);
});

test("dry-run performs zero writes while apply writes exact payloads and is strictly idempotent", async () => {
  const mock = createMockCloudflareApi({
    zones: [
      { id: "zone-site-001", name: "example.org" },
      { id: "zone-parent-002", name: "example.net" },
    ],
    recordsByZone: {
      "zone-site-001": [
        { id: "rec-a-1", type: "A", name: "example.org", content: "192.0.2.10", ttl: 1, proxied: true },
      ],
      "zone-parent-002": [
        { id: "rec-apex-dmarc", type: "TXT", name: "_dmarc.example.net", content: "v=DMARC1; p=none;", ttl: 1, proxied: false },
      ],
    },
  });

  const logs = [];
  const dryParsed = parseArgs(
    ["--site-domain", "example.org", "--cluster-domain", "apps.example.net"],
    {}
  );
  const dryOutcome = await runHardening(dryParsed, {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
    log: (line) => logs.push(line),
  });

  assert.equal(dryOutcome.mode, "dry-run");
  assert.equal(dryOutcome.results.length, 2);
  assert.equal(
    mock.requests.filter((r) => r.method === "POST" || r.method === "PATCH").length,
    0,
    "dry-run must execute zero write requests"
  );
  for (const res of dryOutcome.results) {
    assert.equal(res.applied, false);
    assert.equal(res.plan.creates.length, 10);
    assert.equal(res.plan.updates.length, 0);
  }

  // Apply changes for both custom domains (including subdomain inside parent zone example.net)
  const applyParsed = parseArgs(
    ["--site-domain", "example.org", "--cluster-domain", "apps.example.net", "--apply"],
    {}
  );
  const applyOutcome = await runHardening(applyParsed, {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });

  assert.equal(applyOutcome.mode, "apply");
  assert.equal(applyOutcome.results[0].zone.name, "example.org");
  assert.equal(applyOutcome.results[1].zone.name, "example.net");
  assert.equal(applyOutcome.results[0].created.length, 10);
  assert.equal(applyOutcome.results[1].created.length, 10);

  const postBodies = mock.requests.filter((r) => r.method === "POST").map((r) => r.body);
  assert.equal(postBodies.length, 20);
  for (const payload of postBodies) {
    assert.equal(payload.proxied, false);
    assert.equal(payload.ttl, 1);
  }

  // Verify exact Null MX, SPF, DKIM, DMARC, and CAA payloads on apps.example.net
  const clusterPayloads = postBodies.filter(
    (p) => p.name === "apps.example.net" || p.name.endsWith(".apps.example.net")
  );
  assert.equal(clusterPayloads.length, 10);
  assert.deepEqual(
    clusterPayloads.find((p) => p.type === "MX"),
    { type: "MX", name: "apps.example.net", content: ".", priority: 0, ttl: 1, proxied: false }
  );
  assert.deepEqual(
    clusterPayloads.find((p) => p.type === "TXT" && p.name === "apps.example.net"),
    { type: "TXT", name: "apps.example.net", content: DESIRED_SPF, ttl: 1, proxied: false }
  );
  assert.deepEqual(
    clusterPayloads.find((p) => p.type === "TXT" && p.name === "_dmarc.apps.example.net"),
    { type: "TXT", name: "_dmarc.apps.example.net", content: DESIRED_DMARC, ttl: 1, proxied: false }
  );
  assert.deepEqual(
    clusterPayloads.find((p) => p.type === "TXT" && p.name === "*._domainkey.apps.example.net"),
    {
      type: "TXT",
      name: "*._domainkey.apps.example.net",
      content: DESIRED_NULL_DKIM,
      ttl: 1,
      proxied: false,
    }
  );
  assert.equal(clusterPayloads.filter((p) => p.type === "CAA").length, 6);

  // Parent zone apex DMARC and site A record must remain completely untouched
  assert.equal(
    mock.store.get("zone-parent-002").find((r) => r.id === "rec-apex-dmarc").content,
    "v=DMARC1; p=none;"
  );
  assert.ok(mock.store.get("zone-site-001").find((r) => r.id === "rec-a-1"));

  // Second run must be 100% idempotent with zero creates and zero updates
  const writeCountBeforeSecondRun = mock.requests.filter(
    (r) => r.method === "POST" || r.method === "PATCH"
  ).length;
  const secondOutcome = await runHardening(applyParsed, {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });

  for (const res of secondOutcome.results) {
    assert.equal(res.plan.creates.length, 0);
    assert.equal(res.plan.updates.length, 0);
    assert.equal(res.created.length, 0);
    assert.equal(res.updated.length, 0);
  }
  assert.equal(
    mock.requests.filter((r) => r.method === "POST" || r.method === "PATCH").length,
    writeCountBeforeSecondRun
  );
});

test("upgrades existing DMARC record via PATCH without creating duplicate TXT records", async () => {
  const mock = createMockCloudflareApi({
    zones: [{ id: "zone-site-001", name: "phx.page" }],
    recordsByZone: {
      "zone-site-001": [
        {
          id: "rec-dmarc-existing",
          type: "TXT",
          name: "_dmarc.phx.page",
          content: '"v=DMARC1; p=reject;"',
          ttl: 300,
          proxied: false,
        },
      ],
    },
  });

  const parsed = parseArgs(["--site-domain", "phx.page", "--cluster-domain", "none", "--apply"], {});
  const outcome = await runHardening(parsed, {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });

  const patchCalls = mock.requests.filter((r) => r.method === "PATCH");
  assert.equal(patchCalls.length, 1);
  assert.equal(
    patchCalls[0].pathname,
    "/client/v4/zones/zone-site-001/dns_records/rec-dmarc-existing"
  );
  assert.deepEqual(patchCalls[0].body, {
    type: "TXT",
    name: "_dmarc.phx.page",
    content: DESIRED_DMARC,
    ttl: 1,
    proxied: false,
  });

  const dmarcPosts = mock.requests.filter(
    (r) => r.method === "POST" && r.body?.name === "_dmarc.phx.page"
  );
  assert.equal(dmarcPosts.length, 0);
  assert.equal(outcome.results[0].updated.length, 1);

  const dmarcRecordsInStore = mock.store
    .get("zone-site-001")
    .filter((r) => r.name === "_dmarc.phx.page");
  assert.equal(dmarcRecordsInStore.length, 1);
  assert.equal(dmarcRecordsInStore[0].content, DESIRED_DMARC);
});

test("preserves active Email Routing MX and existing SPF while applying DMARC and 6 CAA", async () => {
  const existingRecords = [
    {
      id: "rec-mx-1",
      type: "MX",
      name: "phx.page",
      content: "route1.mx.cloudflare.net",
      priority: 72,
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-mx-2",
      type: "MX",
      name: "phx.page",
      content: "route2.mx.cloudflare.net",
      priority: 81,
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-spf-cf",
      type: "TXT",
      name: "phx.page",
      content: "v=spf1 include:_spf.mx.cloudflare.net ~all",
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-dmarc-old",
      type: "TXT",
      name: "_dmarc.phx.page",
      content: "v=DMARC1; p=reject;",
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-caa-iodef",
      type: "CAA",
      name: "phx.page",
      data: { flags: 0, tag: "iodef", value: "https://security.example.invalid/caa" },
      ttl: 1,
      proxied: false,
    },
  ];

  const plan = planZoneChanges("phx.page", existingRecords);
  assert.equal(plan.hasActiveMx, true);
  assert.deepEqual(plan.activeMxRecords, ["route1.mx.cloudflare.net", "route2.mx.cloudflare.net"]);
  assert.equal(plan.creates.length, 6);
  assert.ok(plan.creates.every((c) => c.payload.type === "CAA"));
  assert.equal(plan.updates.length, 1);
  assert.equal(plan.updates[0].key, "dmarc");
  assert.equal(plan.updates[0].recordId, "rec-dmarc-old");
  assert.deepEqual(
    plan.preserved.map((p) => p.key),
    ["mx", "spf", "dkim"]
  );

  // Active MX with NO existing SPF still safely adds strict v=spf1 -all
  const withoutSpf = existingRecords.filter((r) => r.id !== "rec-spf-cf");
  const planNoSpf = planZoneChanges("phx.page", withoutSpf);
  assert.equal(planNoSpf.hasActiveMx, true);
  assert.ok(
    planNoSpf.creates.some((c) => c.key === "spf" && c.payload.content === DESIRED_SPF)
  );
  assert.ok(!planNoSpf.creates.some((c) => c.key === "mx"));
  assert.ok(!planNoSpf.creates.some((c) => c.key === "dkim"));

  // Explicit --force-null-mx overrides SPF via PATCH and adds Null MX + Null DKIM
  const forcedPlan = planZoneChanges("phx.page", existingRecords, { forceNullMx: true });
  assert.ok(
    forcedPlan.creates.some(
      (c) => c.key === "mx" && c.payload.content === "." && c.payload.priority === 0
    )
  );
  assert.ok(
    forcedPlan.updates.some(
      (u) => u.key === "spf" && u.recordId === "rec-spf-cf" && u.payload.content === DESIRED_SPF
    )
  );
  assert.ok(
    forcedPlan.creates.some(
      (c) => c.key === "dkim" && c.payload.name === "*._domainkey.phx.page"
    )
  );
  assert.equal(forcedPlan.notes.length, 1);
});

test("preserves unrelated root TXT verification tokens while adding strict SPF and guards custom DKIM", () => {
  const existingRecords = [
    {
      id: "rec-verify-1",
      type: "TXT",
      name: "example.org",
      content: "google-site-verification=unit-test-token-alpha",
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-verify-2",
      type: "TXT",
      name: "example.org",
      content: "custom-ownership-proof=unit-test-token-beta",
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-custom-dkim",
      type: "TXT",
      name: "*._domainkey.example.org",
      content: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",
      ttl: 1,
      proxied: false,
    },
  ];

  const plan = planZoneChanges("example.org", existingRecords);
  assert.equal(plan.updates.length, 0);
  const spfCreate = plan.creates.find((c) => c.key === "spf");
  assert.deepEqual(spfCreate.payload, {
    type: "TXT",
    name: "example.org",
    content: DESIRED_SPF,
    ttl: 1,
    proxied: false,
  });
  assert.ok(
    plan.preserved.some((p) => p.key === "dkim" && p.reason.includes("Custom DKIM"))
  );
  assert.ok(!plan.creates.some((c) => c.key === "dkim"));
});

test("treats Cloudflare empty-string Null MX as unchanged and never overwrites unrelated TXT at _dmarc or *._domainkey", () => {
  const existingRecords = [
    {
      id: "rec-null-mx-empty",
      type: "MX",
      name: "example.org",
      content: "",
      priority: 0,
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-dmarc-unrelated",
      type: "TXT",
      name: "_dmarc.example.org",
      content: "custom-note=do-not-overwrite",
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-dkim-unrelated",
      type: "TXT",
      name: "*._domainkey.example.org",
      content: "unrelated-txt=keep-intact",
      ttl: 1,
      proxied: false,
    },
  ];

  const plan = planZoneChanges("example.org", existingRecords);
  assert.equal(plan.updates.length, 0, "Must never PATCH unrelated TXT records or valid empty-string Null MX");
  assert.ok(
    plan.unchanged.some((u) => u.key === "mx" && u.recordId === "rec-null-mx-empty"),
    "Empty-string Null MX with priority 0 must be unchanged"
  );
  assert.ok(
    plan.creates.some((c) => c.key === "dmarc" && c.payload.content === DESIRED_DMARC),
    "Must create DMARC TXT alongside unrelated _dmarc TXT"
  );
  assert.ok(
    plan.creates.some((c) => c.key === "dkim" && c.payload.content === DESIRED_NULL_DKIM),
    "Must create Null DKIM TXT alongside unrelated *._domainkey TXT"
  );

  // Non-zero priority empty-string Null MX still normalizes to priority 0
  const wrongPriorityPlan = planZoneChanges("example.org", [
    {
      id: "rec-null-mx-bad-prio",
      type: "MX",
      name: "example.org",
      content: "",
      priority: 10,
      ttl: 1,
      proxied: false,
    },
  ]);
  assert.ok(
    wrongPriorityPlan.updates.some(
      (u) => u.key === "mx" && u.recordId === "rec-null-mx-bad-prio" && u.payload.priority === 0
    )
  );
});

test("--psl-pr upserts _psl.<clusterDomain> TXT cleanly and rejects invalid values", async () => {
  for (const invalid of ["3999/", "abc", "0", "-42", "03999", "3999 ", ""]) {
    assert.throws(() => validatePslPr(invalid), `Expected invalid --psl-pr (${invalid})`);
    assert.throws(() => parseArgs(["--psl-pr", invalid], {}));
  }
  assert.throws(() => parseArgs(["--domains", "example.org", "--psl-pr", "3999"], {}));
  assert.throws(() => parseArgs(["--cluster-domain", "none", "--psl-pr", "3999"], {}));

  const mock = createMockCloudflareApi({
    zones: [
      { id: "zone-site-001", name: "phx.page" },
      { id: "zone-cluster-001", name: "phx.direct" },
    ],
    recordsByZone: {
      "zone-site-001": [],
      "zone-cluster-001": [],
    },
  });

  // Create _psl.phx.direct with PR 3999
  const createArgs = parseArgs(["--psl-pr", "3999", "--apply"], {});
  await runHardening(createArgs, {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });

  const sitePsl = mock.store.get("zone-site-001").filter((r) => r.name === "_psl.phx.page");
  assert.equal(sitePsl.length, 0, "_psl must only be placed on clusterDomain");

  const clusterPsl = mock.store
    .get("zone-cluster-001")
    .filter((r) => r.name === "_psl.phx.direct");
  assert.equal(clusterPsl.length, 1);
  assert.equal(clusterPsl[0].content, "https://github.com/publicsuffix/list/pull/3999");

  // Re-run with same PR 3999 produces zero writes
  const writesAfterCreate = mock.requests.filter(
    (r) => r.method === "POST" || r.method === "PATCH"
  ).length;
  const repeatOutcome = await runHardening(createArgs, {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });
  assert.equal(repeatOutcome.results[1].plan.creates.length, 0);
  assert.equal(repeatOutcome.results[1].plan.updates.length, 0);
  assert.equal(
    mock.requests.filter((r) => r.method === "POST" || r.method === "PATCH").length,
    writesAfterCreate
  );

  // Updating to PR 4001 uses PATCH rather than duplicate POST
  const updateArgs = parseArgs(["--psl-pr=4001", "--apply"], {});
  const updateOutcome = await runHardening(updateArgs, {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
    log: () => {},
  });
  assert.equal(updateOutcome.results[1].created.length, 0);
  assert.equal(updateOutcome.results[1].updated.length, 1);
  assert.equal(updateOutcome.results[1].updated[0].key, "psl");
  const updatedPsl = mock.store
    .get("zone-cluster-001")
    .filter((r) => r.name === "_psl.phx.direct");
  assert.equal(updatedPsl.length, 1);
  assert.equal(updatedPsl[0].content, "https://github.com/publicsuffix/list/pull/4001");
});

test("listDnsRecords handles multi-page Cloudflare responses without missing page 2 records", async () => {
  const page1Records = Array.from({ length: 100 }, (_, i) => ({
    id: `rec-a-${i}`,
    type: "A",
    name: `h${i}.example.org`,
    content: "192.0.2.1",
    ttl: 1,
    proxied: false,
  }));
  const page2Records = [
    {
      id: "rec-p2-dmarc",
      type: "TXT",
      name: "_dmarc.example.org",
      content: "v=DMARC1; p=reject;",
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-p2-mx",
      type: "MX",
      name: "example.org",
      content: "route1.mx.cloudflare.net",
      priority: 10,
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-p2-spf",
      type: "TXT",
      name: "example.org",
      content: "v=spf1 include:_spf.mx.cloudflare.net ~all",
      ttl: 1,
      proxied: false,
    },
    {
      id: "rec-p2-caa",
      type: "CAA",
      name: "example.org",
      data: { flags: 0, tag: "issue", value: "letsencrypt.org" },
      ttl: 1,
      proxied: false,
    },
  ];

  const mock = createMockCloudflareApi({
    zones: [{ id: "zone-big-001", name: "example.org" }],
    recordsByZone: { "zone-big-001": [...page1Records, ...page2Records] },
    pageSize: 100,
  });

  const all = await listDnsRecords("zone-big-001", {
    apiToken: TEST_TOKEN,
    fetchImpl: mock.fetchImpl,
  });
  assert.equal(all.length, 104);
  assert.equal(mock.requests.filter((r) => r.method === "GET").length, 2);

  const plan = planZoneChanges("example.org", all);
  assert.equal(plan.hasActiveMx, true);
  assert.equal(plan.updates.length, 1);
  assert.equal(plan.updates[0].recordId, "rec-p2-dmarc");
  assert.equal(plan.creates.length, 5);
});

test("never exposes CLOUDFLARE_API_TOKEN in thrown errors", async () => {
  const secretToken = "cf-secret-token-never-echo-998877";
  const leakingFetch = async () =>
    new Response(
      JSON.stringify({
        success: false,
        errors: [{ code: 9109, message: `Unauthorized token ${secretToken}` }],
      }),
      { status: 403, headers: { "Content-Type": "application/json" } }
    );

  await assert.rejects(
    () => lookupZone("example.org", { apiToken: secretToken, fetchImpl: leakingFetch }),
    (err) => {
      assert.ok(!err.message.includes(secretToken), "error message must redact token");
      assert.ok(err.message.includes("[REDACTED]"));
      return true;
    }
  );

  const plan = planZoneChanges("example.org", []);
  await assert.rejects(
    () =>
      applyPlan(plan, {
        zoneId: "zone-site-001",
        apiToken: secretToken,
        apply: true,
        fetchImpl: async () => {
          throw new Error(`network failure carrying ${secretToken}`);
        },
      }),
    (err) => {
      assert.ok(!err.message.includes(secretToken));
      assert.ok(err.message.includes("[REDACTED]"));
      return true;
    }
  );

  // Whitespace-padded token trims Authorization header and redacts both raw and trimmed values
  const paddedToken = `  ${secretToken}\n`;
  let capturedAuth = "";
  await assert.rejects(
    () =>
      lookupZone("example.org", {
        apiToken: paddedToken,
        fetchImpl: async (_url, init) => {
          capturedAuth = init.headers.Authorization;
          throw new Error(`raw ${paddedToken} and trimmed ${secretToken}`);
        },
      }),
    (err) => {
      assert.equal(capturedAuth, `Bearer ${secretToken}`);
      assert.ok(!err.message.includes(secretToken));
      assert.ok(!err.message.includes(paddedToken));
      assert.ok(err.message.includes("[REDACTED]"));
      return true;
    }
  );
});

test("verifyZoneDns passes hardened zones and reports missing records via mocked DoH JSON", async () => {
  const fullCaaAnswers = CLOUDFLARE_CAA_RECORDS.map((r) => ({
    name: "example.org",
    type: 257,
    TTL: 300,
    data: `${r.flags} ${r.tag} "${r.value}"`,
  }));

  // 1. Fully hardened zone with Null MX, strict SPF, Null DKIM, DMARC, 6 CAA, and PSL TXT
  const passDoh = createMockDoh({
    "_dmarc.example.org|TXT": {
      answers: [{ name: "_dmarc.example.org", type: 16, data: `"${DESIRED_DMARC}"` }],
    },
    "example.org|CAA": { answers: fullCaaAnswers },
    "example.org|MX": {
      answers: [{ name: "example.org", type: 15, data: "0 ." }],
    },
    "example.org|TXT": {
      answers: [{ name: "example.org", type: 16, data: `"${DESIRED_SPF}"` }],
    },
    "*._domainkey.example.org|TXT": {
      answers: [{ name: "*._domainkey.example.org", type: 16, data: `"${DESIRED_NULL_DKIM}"` }],
    },
    "_psl.example.org|TXT": {
      answers: [
        {
          name: "_psl.example.org",
          type: 16,
          data: '"https://github.com/publicsuffix/list/pull/3999"',
        },
      ],
    },
  });

  const passReport = await verifyZoneDns("example.org", {
    fetchImpl: passDoh.fetchImpl,
    pslPr: "3999",
  });
  assert.equal(passReport.ok, true);
  assert.equal(passReport.missing.length, 0);
  assert.equal(passReport.checks.length, 6);
  for (const req of passDoh.requests) {
    assert.equal(req.headers.Accept, "application/dns-json");
    assert.equal(req.headers.Authorization, undefined);
    assert.ok(req.url.startsWith(CLOUDFLARE_DOH_ENDPOINT));
  }

  // 2. Unhardened zone with active Email Routing MX, old DMARC, and missing CAA
  const failDoh = createMockDoh({
    "_dmarc.phx.page|TXT": {
      answers: [{ name: "_dmarc.phx.page", type: 16, data: '"v=DMARC1; p=reject;"' }],
    },
    "phx.page|CAA": { answers: [] },
    "phx.page|MX": {
      answers: [{ name: "phx.page", type: 15, data: "72 route1.mx.cloudflare.net." }],
    },
    "phx.page|TXT": {
      answers: [
        { name: "phx.page", type: 16, data: '"v=spf1 include:_spf.mx.cloudflare.net ~all"' },
      ],
    },
  });

  const parsedVerify = parseArgs(["--site-domain", "phx.page", "--cluster-domain", "none", "--verify"], {});
  const verifyLogs = [];
  const outcome = await runHardening(parsedVerify, {
    apiToken: "",
    fetchImpl: failDoh.fetchImpl,
    log: (line) => verifyLogs.push(line),
  });

  assert.equal(outcome.mode, "verify");
  assert.equal(outcome.ok, false);
  const report = outcome.results[0];
  assert.equal(report.ok, false);
  assert.equal(report.hasActiveMx, true);
  assert.equal(report.checks.find((c) => c.id === "dmarc").status, "mismatch");
  assert.equal(report.checks.find((c) => c.id === "caa").missing.length, 6);
  assert.equal(report.checks.find((c) => c.id === "mx").status, "preserved");
  assert.equal(report.checks.find((c) => c.id === "spf").status, "preserved");
  assert.equal(report.checks.find((c) => c.id === "dkim").status, "skipped");
  assert.equal(report.missing.length, 2);
});

test("USAGE_TEXT documents minimal scoped permissions cleanly", async () => {
  assert.match(USAGE_TEXT, /Zone \/ Zone \/ Read/);
  assert.match(USAGE_TEXT, /Zone \/ DNS \/ Edit/);
  assert.match(USAGE_TEXT, /CLOUDFLARE_API_TOKEN/);
  assert.ok(!/[\u2014\u2013\u00b7\uff1a]/.test(USAGE_TEXT));
  assert.equal(CLOUDFLARE_API_BASE, "https://api.cloudflare.com/client/v4");

  const lines = [];
  const helpOutcome = await runHardening(parseArgs(["--help"], {}), {
    log: (line) => lines.push(line),
  });
  assert.equal(helpOutcome.mode, "help");
  assert.equal(helpOutcome.ok, true);
  assert.equal(lines[0], USAGE_TEXT);
});

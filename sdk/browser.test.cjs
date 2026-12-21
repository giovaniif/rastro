const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
test("trace joins across authentication without leaking the request", async () => {
  const requests = [];
  const ctx = {
    Headers,
    performance,
    crypto: require("node:crypto"),
    addEventListener() {},
    setTimeout() {
      return 1;
    },
    clearTimeout() {},
    async fetch(path, init) {
      requests.push({ path, init });
      return { ok: true, status: 200 };
    },
  };
  vm.runInNewContext(fs.readFileSync(__dirname + "/browser.js", "utf8"), ctx);
  let ready = false;
  const t = ctx.createRastro({
    endpoint: "/events",
    routes: ["/api"],
    version: "1.0",
    canSend: () => ready,
  });
  await t.request("/api", {
    body: "user input",
    method: "POST",
    headers: { Authorization: "Bearer secret" },
  });
  await t.flush();
  assert.equal(requests.length, 1);
  ready = true;
  await t.flush();
  await t.flush();
  assert.equal(requests.length, 2);
  const raw = requests[1].init.body;
  assert.doesNotMatch(raw, /user input|secret/);
  const b = JSON.parse(raw);
  assert.equal(b.platform, "web");
  assert.equal(requests[0].init.headers.get("X-Session-ID"), b.session);
  const id = requests[0].init.headers.get("X-Request-ID");
  assert.deepEqual(
    b.events.filter((e) => e.requestId === id).map((e) => e.kind),
    ["network", "log"],
  );
});

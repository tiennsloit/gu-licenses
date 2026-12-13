"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const lib = require("../lib");
const { createServer } = require("../server");

// A stand-in for gu's makers' key: the tests sign their own licences with it.
const maker = crypto.generateKeyPairSync("ed25519");
const MAKER_PUB = maker.publicKey.export({ type: "spki", format: "der" }).toString("base64");

function licence(over = {}) {
  const p = {
    v: 1, id: "lic_test1", org: "Acme", seats: 2, mode: "checkin",
    validFrom: "2026-01-01T00:00:00.000Z", validUntil: "2027-06-30T23:59:59.999Z", issuedAt: "2026-01-01T00:00:00.000Z",
    checkinUrl: "https://license.getmarsic.cc", ...over,
  };
  const body = `gul1.${Buffer.from(JSON.stringify(p)).toString("base64url")}`;
  return `${body}.${crypto.sign(null, Buffer.from(body), maker.privateKey).toString("base64url")}`;
}

function ctxFor(dir, nowIso = "2026-12-13T00:00:00.000Z") {
  return { publicKeyB64: MAKER_PUB, server: lib.loadServerKey(dir), store: lib.createStore(dir), revoked: lib.loadRevoked(dir), now: new Date(nowIso) };
}
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "gul-"));

test("check-in gives a lease signed by this server, capped at the licence end", () => {
  const dir = tmp();
  const ctx = ctxFor(dir, "2027-06-20T00:00:00.000Z");
  const r = lib.checkin({ licence: licence(), deviceId: "device-aaaa", name: "PC 1" }, ctx);
  assert.equal(r.status, 200);
  const l = lib.verifyLease(r.body.lease, ctx.server.publicKeyB64);
  assert.ok(l.ok);
  assert.equal(l.payload.device, "device-aaaa");
  assert.equal(r.body.validUntil, "2027-06-30T23:59:59.999Z");
  // The key survives a restart.
  assert.equal(lib.loadServerKey(dir).publicKeyB64, ctx.server.publicKeyB64);
});

test("seats are counted; the same device renews; an expired lease frees its seat", () => {
  const dir = tmp();
  const ctx = ctxFor(dir);
  assert.equal(lib.checkin({ licence: licence(), deviceId: "device-aaaa" }, ctx).status, 200);
  assert.equal(lib.checkin({ licence: licence(), deviceId: "device-bbbb" }, ctx).status, 200);
  const full = lib.checkin({ licence: licence(), deviceId: "device-cccc" }, ctx);
  assert.equal(full.status, 409);
  assert.equal(full.body.error, "no-seat");
  assert.equal(lib.checkin({ licence: licence(), deviceId: "device-aaaa" }, ctx).status, 200);
  // 31 days on, nobody checked in again: both seats are free. Reloaded from disk.
  const later = ctxFor(dir, "2027-01-14T00:00:00.000Z");
  assert.equal(lib.checkin({ licence: licence(), deviceId: "device-cccc" }, later).status, 200);
});

test("refuses forged, offline, ended, revoked and other servers' licences", () => {
  const dir = tmp();
  const ctx = ctxFor(dir);
  const good = licence();
  const forged = good.slice(0, -4) + (good.endsWith("AAAA") ? "BBBB" : "AAAA");
  assert.equal(lib.checkin({ licence: forged, deviceId: "device-aaaa" }, ctx).body.error, "bad-licence");
  assert.equal(lib.checkin({ licence: licence({ mode: "offline" }), deviceId: "device-aaaa" }, ctx).body.error, "offline-licence");
  assert.equal(lib.checkin({ licence: licence({ validUntil: "2026-12-01T00:00:00.000Z" }), deviceId: "device-aaaa" }, ctx).body.error, "ended");
  assert.equal(lib.checkin({ licence: licence({ mode: "server", serverKey: MAKER_PUB }), deviceId: "device-aaaa" }, ctx).body.error, "wrong-server");
  assert.equal(lib.checkin({ licence: licence({ mode: "server", serverKey: ctx.server.publicKeyB64 }), deviceId: "device-aaaa" }, ctx).status, 200);
  fs.writeFileSync(path.join(dir, "revoked.txt"), "lic_test1 # unpaid\n");
  assert.equal(lib.checkin({ licence: good, deviceId: "device-aaaa" }, ctxFor(dir)).body.error, "revoked");
  assert.equal(lib.checkin({ licence: good, deviceId: "x" }, ctx).body.error, "bad-device");
});

test("release frees a seat", () => {
  const ctx = ctxFor(tmp());
  lib.checkin({ licence: licence({ seats: 1 }), deviceId: "device-aaaa" }, ctx);
  assert.equal(lib.checkin({ licence: licence({ seats: 1 }), deviceId: "device-bbbb" }, ctx).status, 409);
  assert.deepEqual(lib.release({ licence: licence({ seats: 1 }), deviceId: "device-aaaa" }, ctx).body, { released: true });
  assert.equal(lib.checkin({ licence: licence({ seats: 1 }), deviceId: "device-bbbb" }, ctx).status, 200);
});

test("HTTP: health, check-in, and seats only with the admin token", async () => {
  const dir = tmp();
  const { http: s, adminToken, serverKey } = createServer({ dataDir: dir, publicKeyB64: MAKER_PUB, now: () => new Date("2026-12-13T00:00:00Z") });
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${s.address().port}`;
  try {
    const h = await (await fetch(`${base}/v1/health`)).json();
    assert.deepEqual([h.ok, h.service, h.key], [true, "gu-licenses", serverKey]);
    const c = await fetch(`${base}/v1/checkin`, { method: "POST", body: JSON.stringify({ licence: licence(), deviceId: "device-aaaa" }) });
    assert.equal(c.status, 200);
    assert.equal((await fetch(`${base}/v1/checkin`, { method: "POST", body: "nope" })).status, 400);
    assert.equal((await fetch(`${base}/v1/seats`)).status, 401);
    const seats = await (await fetch(`${base}/v1/seats`, { headers: { authorization: `Bearer ${adminToken}` } })).json();
    assert.equal(seats.lic_test1.used, 1);
    assert.equal(fs.statSync(path.join(dir, "server-key.pem")).mode & 0o777, 0o600);
  } finally {
    s.close();
  }
});

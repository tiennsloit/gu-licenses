"use strict";
/**
 * gu LICENCE SERVER: the logic, with no HTTP in it.
 *
 * WHAT IT DOES: a gu with a check-in (B) or own-server (C) org licence checks in here about every
 * 30 days. This server counts seats per licence and hands out a SEAT LEASE, signed with this
 * server's OWN key:
 *
 *   gls1.<base64url(JSON lease)>.<base64url(Ed25519 signature over "gls1.<lease>")>
 *
 * WHAT IT CANNOT DO: make licences. A licence (gul1.…) is signed by gu's makers with a key that is
 * never on this server; this server only CHECKS it, with the public half. So it cannot raise the
 * seats or move the end date: both are inside the signed licence, and a lease never runs past it.
 *
 * C (own server): the licence names this server's public key (serverKey). A C licence naming a
 * different key is refused, so one customer's server cannot serve another's licence.
 */
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const LICENCE_PREFIX = "gul1";
const LEASE_PREFIX = "gls1";
const MODES = ["offline", "checkin", "server"];
const LEASE_DAYS = 30;
const DAY_MS = 86_400_000;
const CLOCK_SKEW_MS = 10 * 60_000;
/** The public half of gu's licence key: the same one every gu carries (cli-token.mjs). */
const DEFAULT_LICENCE_PUBLIC_KEY = "MCowBQYDK2VwAyEA2xkKnY+xWGoS4Nvc7DEHCCurdQQYZGl/x7kPp+gDmvY=";

const b64url = (buf) => Buffer.from(buf).toString("base64url");

/** Same rules as gu's verifyOrgLicence (org-licence.mjs). Never throws. → { ok, payload } | { ok:false, why } */
function verifyLicence(licence, publicKeyB64) {
  if (typeof licence !== "string") return { ok: false, why: "malformed" };
  const parts = licence.trim().split(".");
  if (parts.length !== 3 || !parts[1] || !parts[2]) return { ok: false, why: "malformed" };
  if (parts[0] !== LICENCE_PREFIX) return { ok: false, why: "unknown-version" };
  try {
    const key = crypto.createPublicKey({ key: Buffer.from(String(publicKeyB64), "base64"), format: "der", type: "spki" });
    if (!crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), key, Buffer.from(parts[2], "base64url"))) {
      return { ok: false, why: "bad-signature" };
    }
  } catch {
    return { ok: false, why: "bad-signature" };
  }
  let p;
  try {
    p = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  } catch {
    return { ok: false, why: "bad-payload" };
  }
  const good =
    p && p.v === 1 && typeof p.id === "string" && typeof p.org === "string" && Number.isInteger(p.seats) && p.seats > 0 &&
    MODES.includes(p.mode) && !Number.isNaN(Date.parse(p.validFrom)) && !Number.isNaN(Date.parse(p.validUntil)) &&
    (p.mode === "offline" || typeof p.checkinUrl === "string") && (p.mode !== "server" || typeof p.serverKey === "string");
  return good ? { ok: true, payload: p } : { ok: false, why: "bad-payload" };
}

/** This server's key pair: made on first start, kept in dataDir (0600). → { privateKey, publicKeyB64 } */
function loadServerKey(dataDir) {
  const file = path.join(dataDir, "server-key.pem");
  let pem;
  try {
    pem = fs.readFileSync(file, "utf8");
  } catch (e) {
    if (e.code !== "ENOENT") throw e;
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    pem = privateKey.export({ type: "pkcs8", format: "pem" });
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, pem, { mode: 0o600, flag: "wx" });
  }
  const privateKey = crypto.createPrivateKey(pem);
  const publicKeyB64 = crypto.createPublicKey(privateKey).export({ type: "spki", format: "der" }).toString("base64");
  return { privateKey, publicKeyB64 };
}

/** The token GET /v1/seats asks for: made on first start, kept in dataDir (0600). Read it on the server. */
function loadAdminToken(dataDir) {
  const file = path.join(dataDir, "admin-token");
  try {
    return fs.readFileSync(file, "utf8").trim();
  } catch (e) {
    if (e.code !== "ENOENT") throw e;
    const token = crypto.randomBytes(32).toString("hex");
    fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, token + "\n", { mode: 0o600, flag: "wx" });
    return token;
  }
}

/** Licence ids an operator has revoked: one per line in dataDir/revoked.txt (# comments). */
function loadRevoked(dataDir) {
  try {
    return new Set(
      fs.readFileSync(path.join(dataDir, "revoked.txt"), "utf8").split("\n").map((l) => l.replace(/#.*/, "").trim()).filter(Boolean)
    );
  } catch {
    return new Set();
  }
}

/** Leases on disk: { [licenceId]: { [deviceId]: { name, first, last, until } } }. Written whole, atomically. */
function createStore(dataDir) {
  const file = path.join(dataDir, "leases.json");
  let data = {};
  try {
    data = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    if (e.code !== "ENOENT") throw new Error(`${file} is unreadable (${e.message}); fix or move it before starting`);
  }
  return {
    get: () => data,
    save() {
      fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
      const tmp = `${file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(data, null, 1), { mode: 0o600 });
      fs.renameSync(tmp, file);
    },
  };
}

function signLease(lease, privateKey) {
  const body = `${LEASE_PREFIX}.${b64url(JSON.stringify(lease))}`;
  return `${body}.${b64url(crypto.sign(null, Buffer.from(body, "utf8"), privateKey))}`;
}

/** For gu's side and the tests: check a lease against a server key. → { ok, payload } | { ok:false } */
function verifyLease(text, serverKeyB64) {
  try {
    const parts = String(text).split(".");
    if (parts.length !== 3 || parts[0] !== LEASE_PREFIX) return { ok: false };
    const key = crypto.createPublicKey({ key: Buffer.from(serverKeyB64, "base64"), format: "der", type: "spki" });
    if (!crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), key, Buffer.from(parts[2], "base64url"))) return { ok: false };
    return { ok: true, payload: JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) };
  } catch {
    return { ok: false };
  }
}

const DEVICE_RE = /^[A-Za-z0-9._:-]{8,128}$/;

/** Drop leases that have run out, so they stop holding a seat. */
function prune(byDevice, now) {
  for (const [d, l] of Object.entries(byDevice)) if (Date.parse(l.until) <= now) delete byDevice[d];
}

/**
 * A check-in. → { status, body }. Pure except for the store.
 * ctx: { publicKeyB64 (licence key), server: { privateKey, publicKeyB64 }, store, revoked:Set, now:Date }
 */
function checkin(input, ctx) {
  const now = ctx.now.getTime();
  const deviceId = typeof input?.deviceId === "string" ? input.deviceId : "";
  if (!DEVICE_RE.test(deviceId)) return { status: 400, body: { error: "bad-device", message: "deviceId must be 8–128 letters, digits or . _ : -" } };
  const v = verifyLicence(input?.licence, ctx.publicKeyB64);
  if (!v.ok) return { status: 403, body: { error: "bad-licence", message: `The licence was refused (${v.why}).` } };
  const p = v.payload;
  if (p.mode === "offline") return { status: 400, body: { error: "offline-licence", message: "An offline licence does not check in." } };
  if (p.mode === "server" && p.serverKey !== ctx.server.publicKeyB64) {
    return { status: 403, body: { error: "wrong-server", message: "This licence belongs to a different licence server." } };
  }
  if (ctx.revoked.has(p.id)) return { status: 403, body: { error: "revoked", message: `The licence for ${p.org} was revoked.` } };
  if (Date.parse(p.validFrom) - now > CLOCK_SKEW_MS) return { status: 403, body: { error: "not-started", message: `The licence for ${p.org} has not started.` } };
  const licenceEnd = Date.parse(p.validUntil);
  if (licenceEnd <= now) return { status: 403, body: { error: "ended", message: `The licence for ${p.org} has ended.` } };

  const all = ctx.store.get();
  const byDevice = (all[p.id] ??= {});
  prune(byDevice, now);
  const used = Object.keys(byDevice).length;
  if (!byDevice[deviceId] && used >= p.seats) {
    ctx.store.save();
    return {
      status: 409,
      body: { error: "no-seat", seats: p.seats, used, message: `All ${p.seats} seats of the licence for ${p.org} are in use. A seat frees up when a computer has not checked in for ${LEASE_DAYS} days, or when IT releases it.` },
    };
  }
  const until = new Date(Math.min(now + LEASE_DAYS * DAY_MS, licenceEnd)).toISOString();
  const name = typeof input.name === "string" ? input.name.slice(0, 80) : "";
  const issuedAt = ctx.now.toISOString();
  byDevice[deviceId] = { name, first: byDevice[deviceId]?.first ?? issuedAt, last: issuedAt, until };
  ctx.store.save();
  const lease = signLease({ v: 1, licence: p.id, org: p.org, device: deviceId, issuedAt, validUntil: until }, ctx.server.privateKey);
  return { status: 200, body: { lease, validUntil: until, seats: p.seats, used: Object.keys(byDevice).length } };
}

/** Give a seat back. The licence text is the proof the caller may: anyone holding it can check in anyway. */
function release(input, ctx) {
  const v = verifyLicence(input?.licence, ctx.publicKeyB64);
  if (!v.ok) return { status: 403, body: { error: "bad-licence" } };
  const byDevice = ctx.store.get()[v.payload.id];
  const had = Boolean(byDevice && byDevice[input.deviceId]);
  if (had) {
    delete byDevice[input.deviceId];
    ctx.store.save();
  }
  return { status: 200, body: { released: had } };
}

/** For the operator: seats in use per licence. */
function seats(ctx) {
  const now = ctx.now.getTime();
  const out = {};
  for (const [id, byDevice] of Object.entries(ctx.store.get())) {
    const active = Object.entries(byDevice).filter(([, l]) => Date.parse(l.until) > now);
    out[id] = { used: active.length, devices: active.map(([device, l]) => ({ device, ...l })) };
  }
  return out;
}

module.exports = {
  LEASE_DAYS,
  DEFAULT_LICENCE_PUBLIC_KEY,
  verifyLicence,
  verifyLease,
  loadServerKey,
  loadAdminToken,
  loadRevoked,
  createStore,
  checkin,
  release,
  seats,
};

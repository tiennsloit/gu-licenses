"use strict";
/**
 * gu licence server — HTTP.
 *
 *   GET  /v1/health    { ok, service, version, key }      public; key = this server's lease key
 *   POST /v1/checkin   { licence, deviceId, name? }       → { lease, validUntil, seats, used }
 *   POST /v1/release   { licence, deviceId }              → { released }
 *   GET  /v1/seats     Authorization: Bearer <data/admin-token>
 *
 * Settings (licence.env, written by the deploy app):
 *   PORT                 default 4010, listens on 127.0.0.1 only (nginx sits in front)
 *   HOST                 default 127.0.0.1
 *   DATA_DIR             default ./data
 *   LICENCE_PUBLIC_KEY   default: gu's built-in licence key
 */
const http = require("node:http");
const crypto = require("node:crypto");
const path = require("node:path");
const lib = require("./lib");
const { version } = require("./package.json");

const MAX_BODY = 16 * 1024;

function createServer(opts = {}) {
  const dataDir = opts.dataDir ?? process.env.DATA_DIR ?? path.join(__dirname, "data");
  const publicKeyB64 = opts.publicKeyB64 ?? (process.env.LICENCE_PUBLIC_KEY || lib.DEFAULT_LICENCE_PUBLIC_KEY);
  const server = lib.loadServerKey(dataDir);
  const adminToken = lib.loadAdminToken(dataDir);
  const store = lib.createStore(dataDir);
  const now = opts.now ?? (() => new Date());
  const ctx = () => ({ publicKeyB64, server, store, revoked: lib.loadRevoked(dataDir), now: now() });

  const send = (res, status, body) => {
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify(body));
  };
  const readJson = (req) =>
    new Promise((resolve) => {
      let size = 0;
      const chunks = [];
      req.on("data", (c) => {
        size += c.length;
        if (size > MAX_BODY) {
          resolve(undefined);
          req.destroy();
        } else chunks.push(c);
      });
      req.on("end", () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch {
          resolve(undefined);
        }
      });
      req.on("error", () => resolve(undefined));
    });
  const isAdmin = (req) => {
    const given = Buffer.from(String(req.headers.authorization ?? "").replace(/^Bearer\s+/i, ""));
    const want = Buffer.from(adminToken);
    return given.length === want.length && crypto.timingSafeEqual(given, want);
  };

  const http_ = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    try {
      if (req.method === "GET" && url.pathname === "/v1/health") {
        return send(res, 200, { ok: true, service: "gu-licenses", version, key: server.publicKeyB64 });
      }
      if (req.method === "POST" && (url.pathname === "/v1/checkin" || url.pathname === "/v1/release")) {
        const body = await readJson(req);
        if (!body || typeof body !== "object") return send(res, 400, { error: "bad-request", message: "Send JSON, at most 16 KB." });
        const r = url.pathname === "/v1/checkin" ? lib.checkin(body, ctx()) : lib.release(body, ctx());
        return send(res, r.status, r.body);
      }
      if (req.method === "GET" && url.pathname === "/v1/seats") {
        if (!isAdmin(req)) return send(res, 401, { error: "unauthorised" });
        return send(res, 200, lib.seats(ctx()));
      }
      return send(res, 404, { error: "not-found" });
    } catch (e) {
      console.error(`${req.method} ${url.pathname} failed:`, e);
      return send(res, 500, { error: "server-error" });
    }
  });
  return { http: http_, serverKey: server.publicKeyB64, adminToken };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 4010);
  const host = process.env.HOST || "127.0.0.1";
  const { http: s, serverKey } = createServer();
  s.listen(port, host, () => console.log(`gu-licenses ${version} on ${host}:${port} — lease key ${serverKey}`));
}

module.exports = { createServer };

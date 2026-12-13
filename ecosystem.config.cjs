// pm2 reads this. The deploy app checks apps[0].name is exactly "gu-licenses" before it reloads.
const fs = require("node:fs");
const path = require("node:path");

// licence.env (written by the deploy app) → env. KEY=VALUE lines; # comments.
const env = {};
try {
  for (const line of fs.readFileSync(path.join(__dirname, "licence.env"), "utf8").split("\n")) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (m) env[m[1]] = m[2].replace(/^"(.*)"$/, "$1");
  }
} catch {
  /* no licence.env yet: the defaults in server.js apply */
}

module.exports = {
  apps: [{ name: "gu-licenses", script: "server.js", cwd: __dirname, env, max_memory_restart: "200M" }],
};

# gu-licenses

gu's licence server. A gu with a **check-in** org licence checks in with `licenses.getmarsic.cc`; a gu
with an **own-server** licence checks in with this same program running on the customer's network.
It counts seats and hands out 30-day seat leases signed with its own key.

It cannot make licences: those are signed by gu's makers with a key that is never here. It only
checks them, so it cannot add seats or move an end date.

| | |
|---|---|
| `GET /v1/health` | `{ ok, service, version, key }`: `key` is this server's lease key (put it in an own-server licence) |
| `POST /v1/checkin` | `{ licence, deviceId, name? }` → `{ lease, validUntil, seats, used }`; 409 `no-seat` when full |
| `POST /v1/release` | `{ licence, deviceId }` → `{ released }` |
| `GET /v1/seats` | `Authorization: Bearer $(cat data/admin-token)` |

Runs on Node 20+, no dependencies. `npm test`, `npm start` (127.0.0.1:4010; put nginx in front).

Settings in `licence.env`: `PORT`, `HOST`, `DATA_DIR`, `LICENCE_PUBLIC_KEY`.
`data/` holds the server key, the admin token and the leases: back it up, never commit it.
To revoke a licence, add its id to `data/revoked.txt`.

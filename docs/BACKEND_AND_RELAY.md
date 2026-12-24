# Backend & Direct LAN Relay

> **Tor Notice:** Tor is **not** implemented in this build (`DIRECT_LAN_MODE`). Traffic between devices and the Go relay uses direct HTTP/HTTPS over the local network.

## Go Backend Structure (`backend/`)
- `cmd/server/main.go` — HTTP server entry point (`-addr`, default `127.0.0.1:8080`; `start-direct-relay.ps1` binds `0.0.0.0:8080`).
- `internal/api/handler.go` — REST handlers and token-bucket rate limiting (`60` burst, `10 req/s` refill per identity).
- `internal/store/store.go` — In-memory `MemoryStore` storing **ciphertext envelopes only** (`MaxQueuePerRecipient = 1000`, `MaxPayloadBytes = 4096`).
- `internal/ratelimit/limiter.go` — Per-identity rate limiter.

## HTTP API Endpoints
| Method & Path | Purpose |
|---|---|
| `GET /health` | Relay health check (`{"ok":true,"status":"ok","relay":"secure-chat"}`) |
| `GET /echo` | Diagnostic echo endpoint |
| `POST /api/v1/prekeys?identity=<fp>` | Upload public identity key bundle & display name |
| `GET /api/v1/prekeys?identity=<fp>` | Fetch peer public key bundle |
| `GET /api/v1/peers` | List online peers (`identity`, `name`, `last_seen`) |
| `POST /api/v1/messages` | Enqueue encrypted message envelope (`202 Accepted`) |
| `GET /api/v1/messages?recipient=<fp>` | Poll queued envelopes for a recipient |
| `DELETE /api/v1/messages?id=<id>&recipient=<fp>` | Acknowledge and remove delivered message |

## Same-Wi-Fi Workflow (No ADB Required)
1. Start the relay on your PC:
   ```powershell
   cd backend
   .\start-direct-relay.ps1
   ```
   By default, **ADB is skipped completely** because two phones on the same Wi-Fi network talk directly to the PC's LAN IP (`http://<PC_IP>:8080`).
2. Allow access on **Private network** if Windows Firewall prompts.
3. On both Android phones, enter `http://<PC_IP>:8080` in **Direct Relay Server URL** (during setup or in **Vault & Relay Settings** → **Update & Test Relay**).
4. Open **Friends & Identity**, set a display name, and tap **Refresh**.

## Optional USB Port-Forwarding Workflow
Pass `-EnableUsbReverse` only when testing a USB-connected phone via `adb reverse tcp:8080 tcp:8080` (`http://127.0.0.1:8080`):
```powershell
.\start-direct-relay.ps1 -EnableUsbReverse
```
`start-direct-relay.ps1` is compatible with Windows PowerShell 5.1 and PowerShell 7+. It safely captures native `adb.exe` stderr (e.g. `* daemon not running; starting now at tcp:5037`) without terminating the script, checks `$LASTEXITCODE` for real errors, and prints clear diagnostics for missing or unauthorized devices.

## Android Network Config
`apps/mobile/android/app/src/main/res/xml/network_security_config.xml` enables `cleartextTrafficPermitted="true"` for local LAN HTTP connections. On untrusted networks, use HTTPS or a VPN.

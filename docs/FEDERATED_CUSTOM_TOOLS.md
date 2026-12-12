# 🧩 Federated Custom Tools Guide (`exposeInMainGateway`)

`winhelm-console-gateway` can act as a **Single Federated MCP Hub** on `/mcp` (`127.0.0.1:18788`), keeping **WinHelm Core** (`18790`) as the base runtime while merging selected tools from **Local MCP Bridges** into the exact same MCP endpoint.

---

## 1. Architecture Overview

```text
AI Client (Gemini / Claude / Codex / Cursor)
        │
        ▼  Single MCP Endpoint: https://<host>.ts.net/mcp (18788)
┌────────────────────────────────────────────────────────┐
│  winhelm-console-gateway (server.js — hot-reload)      │
│  ├─ tools/list  ──► WinHelm Core (56) + Bridge Tools   │
│  └─ tools/call  ──► Route by tool name to target port  │
└──────────┬──────────────────────────────┬──────────────┘
           │                              │
           ▼                              ▼
   WinHelm Core (18790)          Local Bridges (19989..19992)
   (56 OS/Process/File/Git)      ├─ browse (:19989)         -> browse_* (3 tools)
                                 ├─ opencode-tools (:19991) -> oc_* (7 tools)
                                 └─ opencode-serve (:19992) -> ocs_* (14 tools)
```

- **Zero overhead on WinHelm Core:** Custom tools run in isolated child/local processes managed by `local-bridges.mjs`.
- **Single Connector:** AI platforms only need one MCP connection (`https://<host>.ts.net/mcp`) to see both WinHelm's 56 canonical tools and any federated bridge tools.
- **Name Collision Protection:** Canonical WinHelm tool names always take precedence. Use `toolPrefix` (e.g., `"oc_"`) when bridging servers that might share generic names like `read` or `edit`.

---

## 2. Adding a Custom Tool Bridge

### Option A: Via Control Console UI (Recommended)
1. Open **WinHelm Control Console** (`WinHelm Tray.lnk` or `.\start-console.ps1`).
2. Go to **จัดการ Services (`#services`)** → **Extensions & Local MCP Bridges**.
3. Click **`➕ Add Bridge`** (or **`🔍 Auto-Import IDE MCPs`**) and configure:
   - **Name:** e.g. `opencode-tools`
   - **Type:** `stdio → HTTP MCP` (for Node/Bun/Python/Go MCP binaries) or `HTTP Proxy`
   - **Local Listen Port:** e.g. `19991`
   - **Command & Args:** Full path to executable and script (e.g. `bun.exe` + `run D:\mcp\opencode-tools-mcp\src\server.ts`)
   - **Check `🌐 Expose in Main Gateway (/mcp)`**
4. Click **`💾 Save & Start`**.
5. Open **นโยบาย Tools (`#tools`)**, click **`🧩 Custom / Bridge`**, verify each new tool is set to **`🟢 Auto`**, and click **`💾 บันทึก Policy`**.

### Option B: Via `config.json`
Add the bridge entry under `localBridges` with `"exposeInMainGateway": true`, and allow its tool names (or a wildcard prefix like `"oc_*"`) in `allowTools`:

```json
{
  "allowTools": [
    "file_read",
    "file_edit",
    "oc_*"
  ],
  "denyTools": [],
  "localBridges": [
    {
      "name": "opencode-tools",
      "type": "stdio",
      "listenPort": 19991,
      "command": "C:\\Users\\<USER>\\AppData\\Roaming\\npm\\node_modules\\bun\\bin\\bun.exe",
      "args": [
        "run",
        "D:\\mcp\\opencode-tools-mcp\\src\\server.ts"
      ],
      "tailscaleServePort": 8448,
      "enabled": true,
      "requireAuth": true,
      "exposeInMainGateway": true
    }
  ]
}
```

### Supported `localBridges` Fields for Federation
| Field | Type | Description |
| :--- | :--- | :--- |
| `exposeInMainGateway` | `boolean` | When `true`, `server.js` fetches `tools/list` from this bridge, merges them into `/mcp`, and routes matching `tools/call` requests to `127.0.0.1:<listenPort>/mcp`. |
| `toolPrefix` | `string` (optional) | Prepends a prefix (e.g. `"pw_"`) to every tool exposed by this bridge if not already prefixed. |
| `requireAuth` | `boolean` | Uses `~/.winhelm/auth-token` (or `bridge.authToken`) as `Authorization: Bearer <token>` between Gateway and Bridge. |

---

## 3. Wildcard Policy Rules (`allowTools` / `denyTools`)

`server.js` supports trailing `*` prefix wildcards in both `allowTools` and `denyTools`:
- `"oc_*"` allows all tools starting with `oc_`.
- `denyTools` always overrides `allowTools` (e.g., `"allowTools": ["oc_*"]` + `"denyTools": ["oc_webfetch"]` blocks `oc_webfetch` while keeping the rest enabled).
- Toggling **`🟢 Auto`** / **`🔴 Off`** for individual custom tools inside **นโยบาย Tools (`#tools`)** updates `allowTools` / `denyTools` and restarts the Gateway automatically.

---

## 4. Refreshing Tools in Connected AI Clients

AI platforms cache `tools/list` when a session starts. After enabling a new bridge or toggling custom tools:
1. Click **Refresh / Reconnect** on the MCP Connector inside your AI client (Gemini / Claude / Cursor).
2. Start a new chat session so the model loads the updated tool schema.

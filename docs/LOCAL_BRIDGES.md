# 🧩 Extensions & Local MCP Bridges Guide

WinHelm Console & Gateway includes a lightweight **Local MCP Bridges** engine ([`local-bridges.mjs`](../local-bridges.mjs)) that runs alongside the Console without adding weight to `winhelm-mcp` Core.

It supports two bridge modes, both manageable directly from **Services Control (`#services`)** in the Admin Console (no manual JSON editing required):

> 💡 **Want bridge tools merged into the main `/mcp` endpoint (alongside WinHelm's 56 tools)?** See [docs/FEDERATED_CUSTOM_TOOLS.md](FEDERATED_CUSTOM_TOOLS.md).

---

## 1. `stdio → HTTP MCP` (Example: OpenCode Browse)

Many local MCP tools (like [OpenCode Browse](https://opencode.ai/product/browse)) only run over `stdio` (`browse.exe mcp`). WinHelm can expose them as a local **Streamable HTTP MCP** endpoint (`http://127.0.0.1:19989/mcp`) and optionally map them over **Tailscale (`tailnet only`)**.

### Quick Setup via Console UI (1-Click)
1. Install `browse` on Windows (`opencode.ai/product/browse`) and pair the Chrome extension.
2. Open **WinHelm Control Console → Services (`#services`)**.
3. Under **Extensions & Local MCP Bridges**, click **`🌐 + OpenCode Browse`**.
   - Automatically configures `browse` on `127.0.0.1:19989` and Tailscale Serve `:8445` (`tailnet only`).
4. On your remote device inside the same Tailnet (e.g., Termux / Lindesk / another PC), register the MCP URL:
   ```bash
   agy mcp add --type http browse https://<your-tailscale-host>:8445/mcp
   ```

### Equivalent `config.json` Entry
```json
{
  "name": "browse",
  "type": "stdio",
  "listenPort": 19989,
  "command": "C:\\Users\\<USER>\\.local\\bin\\browse.exe",
  "args": ["mcp"],
  "tailscaleServePort": 8445,
  "enabled": true
}
```

---

## 2. `HTTP Proxy (auto-port / Host rewrite)` (Example: Desktop MCP Apps / `lnwjud`)

Some desktop apps run an internal HTTP MCP server that:
- Binds to a dynamic/ephemeral port on `127.0.0.1` after each restart, **or**
- Rejects remote `Host` headers (e.g., `403 Invalid Host: <machine>.ts.net`) because of strict `localhost` host validation.

WinHelm's HTTP Proxy Bridge listens on a fixed local port (e.g. `64465`), automatically resolves the current listening port of the target `.exe` (`targetExePath`), and rewrites `Host: 127.0.0.1:<port>` before forwarding.

### Setup via Console UI
1. Open **WinHelm Control Console → Services (`#services`)**.
2. Click **`➕ Add Bridge`**.
3. Fill in:
   - **Name:** `lnwjud` *(or your app name)*
   - **Type:** `HTTP Proxy (auto-port / port)`
   - **Local Listen Port:** `64465`
   - **Tailscale Serve Port (optional):** `8444`
   - **Target `.exe` Path:** `C:\Users\<USER>\AppData\Local\Programs\lnwjud\lnwjud.exe` *(or any `.exe` path; leave blank and use **Fixed Target Port** if the port never changes)*
4. Click **`💾 Save & Start`**.
5. On your remote client inside the same Tailnet:
   ```bash
   agy mcp add --type http lnwjud https://<your-tailscale-host>:8444/mcp
   ```

### Equivalent `config.json` Entry
```json
{
  "name": "lnwjud",
  "listenPort": 64465,
  "targetExePath": "C:\\Users\\<USER>\\AppData\\Local\\Programs\\lnwjud\\lnwjud.exe",
  "tailscaleServePort": 8444,
  "rewriteHost": true,
  "enabled": true
}
```

---

## 🔒 Security Notes
- Bridges always bind to **`127.0.0.1` only** on Windows.
- `tailscaleServePort` uses **`tailscale serve` (`tailnet only`)**, never `tailscale funnel` — only devices signed in to your own Tailnet can reach them.
- If a bridge target has no built-in authentication (like local desktop apps or stdio tools), keep it restricted to your private Tailnet and disable it from the **Services** tab when not needed.

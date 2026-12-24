import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BRIDGES_ERR_LOG = path.join(__dirname, "bridges.stderr.log");
const logBridgeLifecycle = (tag, detail) => {
  try {
    fs.appendFileSync(BRIDGES_ERR_LOG, `${new Date().toISOString()} [lifecycle:${tag}] pid=${process.pid} ${detail}\n`, "utf8");
  } catch {}
};
process.on("uncaughtException", (err) => {
  logBridgeLifecycle("uncaughtException", err?.stack ?? String(err));
  process.exit(1);
});
process.on("unhandledRejection", (reason) => {
  logBridgeLifecycle("unhandledRejection", reason instanceof Error ? (reason.stack ?? reason.message) : String(reason));
});
for (const sig of ["SIGTERM", "SIGINT", "SIGBREAK"]) {
  process.on(sig, () => {
    logBridgeLifecycle("signal", sig);
    process.exit(0);
  });
}
process.on("exit", (code) => {
  if (code !== 0) logBridgeLifecycle("exit", `code=${code}`);
});
const CONFIG_PATH = path.join(__dirname, "config.json");
const WINHELM_TOKEN_PATH = path.join(os.homedir(), ".winhelm", "auth-token");

function readExpectedToken(bridge) {
  if (typeof bridge?.authToken === "string" && bridge.authToken.trim()) {
    return bridge.authToken.trim();
  }
  try {
    const t = fs.readFileSync(WINHELM_TOKEN_PATH, "utf8").trim();
    return t || null;
  } catch {
    return null;
  }
}

function isAuthorizedRequest(req, bridge) {
  if (!bridge?.requireAuth) return true;
  const expected = readExpectedToken(bridge);
  if (!expected) return false;
  const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || "").trim());
  if (!m) return false;
  const a = Buffer.from(m[1], "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function sendUnauthorized(res) {
  res.writeHead(401, {
    "content-type": "application/json",
    "www-authenticate": 'Bearer realm="winhelm-bridge"',
  });
  res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32001, message: "UNAUTHORIZED" }, id: null }));
}

function loadBridges() {
  try {
    const cfg = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
    return Array.isArray(cfg.localBridges)
      ? cfg.localBridges.filter((b) => b && b.enabled !== false && Number(b.listenPort) > 0)
      : [];
  } catch {
    return [];
  }
}

function resolveExeListeningPort(exePath) {
  return new Promise((resolve) => {
    const normalized = String(exePath || "").trim().replace(/'/g, "''");
    if (!normalized) {
      resolve(null);
      return;
    }
    const isFullPath = normalized.includes("\\") || normalized.includes("/");
    const filter = isFullPath
      ? `$_.ExecutablePath -and $_.ExecutablePath.Equals('${normalized}', 'OrdinalIgnoreCase')`
      : `$_.Name -and $_.Name.Equals('${normalized}', 'OrdinalIgnoreCase')`;
    const ps = [
      `$pids = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { ${filter} } | Select-Object -ExpandProperty ProcessId)`,
      `if (-not $pids -or $pids.Count -eq 0) { exit 0 }`,
      `$c = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess -and ($_.LocalAddress -eq '127.0.0.1' -or $_.LocalAddress -eq '::1') } | Select-Object -First 1 -ExpandProperty LocalPort`,
      `if ($c) { Write-Output $c }`
    ].join("; ");

    execFile(
      "powershell.exe",
      ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
      { timeout: 5000, windowsHide: true },
      (err, stdout) => {
        if (err) {
          resolve(null);
          return;
        }
        const port = Number.parseInt(String(stdout || "").trim(), 10);
        resolve(Number.isInteger(port) && port > 0 && port <= 65535 ? port : null);
      }
    );
  });
}

function createBridgeServer(bridge) {
  const name = String(bridge.name || `bridge-${bridge.listenPort}`);
  const listenHost = "127.0.0.1";
  const listenPort = Number(bridge.listenPort);
  const targetHost = "127.0.0.1";
  const rewriteHost = bridge.rewriteHost !== false;

  let cachedPort = Number(bridge.targetPort) > 0 ? Number(bridge.targetPort) : null;
  let lastLookupAt = 0;

  async function getTargetPort(forceRefresh = false) {
    if (!bridge.targetExePath) return cachedPort;
    const now = Date.now();
    if (!forceRefresh && cachedPort && now - lastLookupAt < 15000) {
      return cachedPort;
    }
    lastLookupAt = now;
    const found = await resolveExeListeningPort(bridge.targetExePath);
    if (found) {
      if (found !== cachedPort) {
        console.log(`[bridge:${name}] resolved ${bridge.targetExePath} -> 127.0.0.1:${found}`);
      }
      cachedPort = found;
    } else if (forceRefresh) {
      cachedPort = null;
    }
    return cachedPort;
  }

  function forwardRequest(req, res, port, allowRetry) {
    const headers = { ...req.headers };
    if (bridge.requireAuth) {
      delete headers.authorization;
    }
    if (rewriteHost) {
      headers.host = `${targetHost}:${port}`;
      delete headers.origin;
    }

    const upstream = http.request(
      {
        hostname: targetHost,
        port,
        path: req.url || "/",
        method: req.method,
        headers,
      },
      (upRes) => {
        res.writeHead(upRes.statusCode || 502, upRes.headers);
        upRes.pipe(res);
      }
    );

    upstream.on("error", async (err) => {
      if (allowRetry && bridge.targetExePath && err.code === "ECONNREFUSED") {
        const refreshed = await getTargetPort(true);
        if (refreshed && refreshed !== port) {
          forwardRequest(req, res, refreshed, false);
          return;
        }
      }
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "application/json" });
      }
      res.end(
        JSON.stringify({
          error: "bridge_upstream_unreachable",
          bridge: name,
          detail: err.message,
        })
      );
    });

    req.on("aborted", () => upstream.destroy());
    req.pipe(upstream);
  }

  const server = http.createServer(async (req, res) => {
    if (!isAuthorizedRequest(req, bridge)) {
      sendUnauthorized(res);
      return;
    }
    const port = await getTargetPort(false);
    if (!port) {
      res.writeHead(503, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "bridge_target_not_listening",
          bridge: name,
          targetExePath: bridge.targetExePath || null,
        })
      );
      return;
    }
    forwardRequest(req, res, port, true);
  });

  server.requestTimeout = 0;
  server.headersTimeout = 0;
  server.listen(listenPort, listenHost, () => {
    console.log(
      `[bridge:${name}] listening on http://${listenHost}:${listenPort}` +
        (bridge.targetExePath ? ` (auto-port: ${bridge.targetExePath})` : ` -> ${targetHost}:${cachedPort}`)
    );
    void getTargetPort(true);
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > 4 * 1024 * 1024) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        resolve(raw ? JSON.parse(raw) : null);
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function createStdioMcpBridgeServer(bridge) {
  const name = String(bridge.name || `stdio-${bridge.listenPort}`);
  const listenHost = "127.0.0.1";
  const listenPort = Number(bridge.listenPort);
  const command = String(bridge.command || "");
  const args = Array.isArray(bridge.args) ? bridge.args.map(String) : [];
  const sessions = new Map();

  function spawnSession(sessionId) {
    const childEnv = bridge.env && typeof bridge.env === "object"
      ? { ...process.env, ...bridge.env }
      : process.env;
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: childEnv,
    });
    const pending = new Map();
    let buffer = "";

    const session = {
      id: sessionId,
      child,
      pending,
      closed: false,
      lastUsedAt: Date.now(),
    };

    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      let nl = buffer.indexOf("\n");
      while (nl !== -1) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (line) {
          try {
            const msg = JSON.parse(line);
            if (msg && msg.id !== undefined && msg.id !== null) {
              const key = String(msg.id);
              const waiter = pending.get(key);
              if (waiter) {
                pending.delete(key);
                clearTimeout(waiter.timer);
                waiter.resolve(msg);
              }
            }
          } catch {
            // ignore non-JSON stdout lines
          }
        }
        nl = buffer.indexOf("\n");
      }
    });

    child.stderr.on("data", (chunk) => {
      const text = chunk.toString("utf8").trim();
      if (text) {
        console.error(`[bridge:${name}:${sessionId.slice(0, 8)}] ${text}`);
      }
    });

    const cleanup = () => {
      if (session.closed) return;
      session.closed = true;
      sessions.delete(sessionId);
      for (const [, waiter] of pending) {
        clearTimeout(waiter.timer);
        waiter.reject(new Error("Stdio MCP process exited"));
      }
      pending.clear();
    };

    child.on("exit", cleanup);
    child.on("error", (err) => {
      console.error(`[bridge:${name}] spawn error:`, err.message);
      cleanup();
    });

    sessions.set(sessionId, session);
    return session;
  }

  function sendRpc(session, message, timeoutMs = 60000) {
    session.lastUsedAt = Date.now();
    if (message.id === undefined || message.id === null) {
      session.child.stdin.write(`${JSON.stringify(message)}\n`);
      return Promise.resolve(null);
    }
    const key = String(message.id);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        session.pending.delete(key);
        reject(new Error(`Timeout waiting for response id=${key}`));
      }, timeoutMs);
      session.pending.set(key, { resolve, reject, timer });
      session.child.stdin.write(`${JSON.stringify(message)}\n`);
    });
  }

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];

    if (req.method === "GET" && urlPath === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, bridge: name, type: "stdio", requireAuth: Boolean(bridge.requireAuth), activeSessions: sessions.size }));
      return;
    }

    if (!isAuthorizedRequest(req, bridge)) {
      sendUnauthorized(res);
      return;
    }

    if (urlPath !== "/mcp") {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
      return;
    }

    const reqSessionId = String(req.headers["mcp-session-id"] || "").trim();

    if (req.method === "DELETE") {
      const s = reqSessionId ? sessions.get(reqSessionId) : null;
      if (s) {
        sessions.delete(reqSessionId);
        s.child.kill();
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (req.method === "GET") {
      res.writeHead(405, { "content-type": "application/json", allow: "POST, DELETE" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed" }, id: null }));
      return;
    }

    if (req.method !== "POST") {
      res.writeHead(405, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "method_not_allowed" }));
      return;
    }

    let payload;
    try {
      payload = await readJsonBody(req);
    } catch {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32700, message: "Parse error" }, id: null }));
      return;
    }

    if (!payload || typeof payload !== "object") {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32600, message: "Invalid Request" }, id: null }));
      return;
    }

    let session = reqSessionId ? sessions.get(reqSessionId) : null;
    const isInit = !Array.isArray(payload) && payload.method === "initialize";
    if (!session) {
      if (reqSessionId && !isInit) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32001, message: "Session not found" }, id: payload.id ?? null }));
        return;
      }
      session = spawnSession(crypto.randomUUID());
    }

    try {
      if (Array.isArray(payload)) {
        const responses = [];
        for (const item of payload) {
          const r = await sendRpc(session, item);
          if (r !== null) responses.push(r);
        }
        if (responses.length === 0) {
          res.writeHead(202, { "mcp-session-id": session.id });
          res.end();
        } else {
          res.writeHead(200, { "content-type": "application/json", "mcp-session-id": session.id });
          res.end(JSON.stringify(responses));
        }
        return;
      }

      const reply = await sendRpc(session, payload);
      if (reply === null) {
        res.writeHead(202, { "mcp-session-id": session.id });
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json", "mcp-session-id": session.id });
      res.end(JSON.stringify(reply));
    } catch (err) {
      res.writeHead(502, { "content-type": "application/json", "mcp-session-id": session.id });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: err.message }, id: payload.id ?? null }));
    }
  });

  // Clean up idle sessions after 30 minutes without activity
  const idleSweep = setInterval(() => {
    const cutoff = Date.now() - 30 * 60 * 1000;
    for (const [id, s] of sessions) {
      if (s.lastUsedAt < cutoff) {
        sessions.delete(id);
        s.child.kill();
      }
    }
  }, 60 * 1000);
  idleSweep.unref();

  server.requestTimeout = 0;
  server.headersTimeout = 0;
  server.listen(listenPort, listenHost, () => {
    console.log(`[bridge:${name}] stdio->http MCP listening on http://${listenHost}:${listenPort}/mcp (${command})`);
  });
}

function startBridgeWatchdog(bridges) {
  const intervalMs = 30_000;
  const timer = setInterval(async () => {
    for (const b of bridges) {
      const port = Number(b.listenPort);
      if (!port) continue;
      const isStdio = b.type === "stdio" || Boolean(b.command);
      const probePath = isStdio ? "/health" : "/";
      try {
        const res = await fetch(`http://127.0.0.1:${port}${probePath}`, {
          signal: AbortSignal.timeout(3000),
        });
        if (res.status >= 500) {
          console.warn(`[watchdog] bridge ${b.name} (:${port}) returned HTTP ${res.status}`);
        }
      } catch (err) {
        console.warn(`[watchdog] bridge ${b.name} (:${port}) unreachable: ${err?.message ?? err}`);
      }
    }
    const hasServeBridge = bridges.some((b) => String(b.name || "").includes("opencode-serve"));
    if (hasServeBridge) {
      const servePort = Number(process.env.OPENCODE_SERVE_PORT || 4096);
      try {
        const res = await fetch(`http://127.0.0.1:${servePort}/api/info`, {
          signal: AbortSignal.timeout(2500),
        });
        if (!res.ok && res.status !== 401) {
          console.warn(`[watchdog] opencode serve (:${servePort}) status ${res.status}`);
        }
      } catch {
        // opencode serve is on-demand via OPENCODE_AUTO_START; log quietly if down after startup
      }
    }
  }, intervalMs);
  timer.unref();
}

const bridges = loadBridges();
if (bridges.length === 0) {
  console.log("[local-bridges] No enabled localBridges configured in config.json. Exiting.");
  process.exit(0);
}

for (const bridge of bridges) {
  if (bridge.type === "stdio" || bridge.command) {
    createStdioMcpBridgeServer(bridge);
  } else {
    createBridgeServer(bridge);
  }
}
startBridgeWatchdog(bridges);

#!/usr/bin/env node
// WinHelm Gemini gateway — query-token gate + tool allowlist in front of WinHelm.
// Design constraints:
//   - no OAuth discovery (those paths must 404)
//   - query token is a bearer secret: never printed, never stored in plaintext
//   - bounded, revocable, single-purpose credential
// Local only. Nothing here talks to the internet; exposure is a separate, explicit step.

import http from "node:http";
import { createHash, timingSafeEqual, randomBytes } from "node:crypto";
import { readFileSync, writeFileSync, appendFileSync, existsSync } from "node:fs";
import { spawn } from "node:child_process";
import { join, resolve } from "node:path";
import os from "node:os";

function getUpstreamAuthToken() {
  if (typeof cfg !== "undefined" && cfg?.upstreamAuthToken && typeof cfg.upstreamAuthToken === "string" && cfg.upstreamAuthToken.trim()) {
    return cfg.upstreamAuthToken.trim();
  }
  const envToken = process.env.WINHELM_AUTH_TOKEN || process.env.MCP_AUTH_TOKEN;
  if (envToken && envToken.trim()) return envToken.trim();
  const tokenFile = join(os.homedir(), ".winhelm", "auth-token");
  if (existsSync(tokenFile)) {
    try {
      const t = readFileSync(tokenFile, "utf8").trim();
      if (t) return t;
    } catch {}
  }
  return null;
}

const DIR = import.meta.dirname;
const GATEWAY_ERR_LOG = join(DIR, "gateway.stdout.log.err");
const logLifecycle = (tag, detail) => {
  try {
    appendFileSync(GATEWAY_ERR_LOG, `${new Date().toISOString()} [lifecycle:${tag}] pid=${process.pid} ${detail}\n`, "utf8");
  } catch {}
};
process.on("uncaughtException", (err) => {
  logLifecycle("uncaughtException", err?.stack ?? String(err));
  process.exit(1);
});
process.on("unhandledRejection", (reason) => {
  logLifecycle("unhandledRejection", reason instanceof Error ? (reason.stack ?? reason.message) : String(reason));
});
for (const sig of ["SIGTERM", "SIGINT", "SIGBREAK"]) {
  process.on(sig, () => {
    logLifecycle("signal", sig);
    process.exit(0);
  });
}
process.on("exit", (code) => {
  if (code !== 0) logLifecycle("exit", `code=${code}`);
});
const configFlag = process.argv.indexOf("--config");
const CONFIG_PATH = configFlag > -1 ? process.argv[configFlag + 1] : join(DIR, "config.json");
const BODY_LIMIT = 8 * 1024 * 1024;
// tools/list from lnwjud measured ~426 KB for 266 tools. 8 MB leaves room to grow
// while still refusing an unbounded buffering path.
const RESPONSE_LIMIT = 8 * 1024 * 1024;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 240;

const sha256hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");

function loadConfig() {
  const cfg = JSON.parse(readFileSync(CONFIG_PATH, "utf8"));
  for (const key of ["listenPort", "upstreamUrl", "allowTools", "denyTools"]) {
    if (!(key in cfg)) throw new Error(`config.json missing "${key}"`);
  }
  const oauthEnabled = Boolean(cfg.oauth?.enabled);
  if (oauthEnabled) {
    if (!cfg.oauth.authority) throw new Error("config.json oauth.authority is required when oauth.enabled is true");
    const ids = Array.isArray(cfg.oauth.clientIds) && cfg.oauth.clientIds.length
      ? cfg.oauth.clientIds
      : cfg.oauth.clientId ? [cfg.oauth.clientId] : [];
    if (ids.length === 0) throw new Error("config.json needs oauth.clientIds (or oauth.clientId)");
    if (ids.some((id) => typeof id !== "string" || !id)) throw new Error("config.json oauth.clientIds must be non-empty strings");
    cfg.oauth.clientIds = ids;
    if (!/^https:\/\/[^/]+$/.test(cfg.oauth.authority)) {
      throw new Error("config.json oauth.authority must be https://<host> with no trailing slash");
    }
    if (Array.isArray(cfg.oauth.authorities)) {
      for (const extra of cfg.oauth.authorities) {
        if (typeof extra !== "string" || !/^https:\/\/[^/]+$/.test(extra)) {
          throw new Error("config.json oauth.authorities entries must be https://<host> with no trailing slash");
        }
      }
    }
  }
  if (!("tokenSha256" in cfg)) {
    if (!oauthEnabled) throw new Error('config.json missing "tokenSha256"');
  } else if (!/^[0-9a-f]{64}$/.test(cfg.tokenSha256)) {
    throw new Error('config.json tokenSha256 is not a 64-char lowercase hex digest — run: node server.js --issue-token');
  }
  return cfg;
}

const PS_EXE = process.platform === "win32"
  ? `${process.env.SystemRoot || "C:\\Windows"}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`
  : "powershell.exe";
const safeLog = (v) => String(v ?? "").replace(/[\r\n\t]/g, "_");

function runPowerShell(command, stdinText) {
  return new Promise((resolve) => {
    const ps = spawn(PS_EXE, ["-NoProfile", "-NonInteractive", "-Command", command], {
      stdio: [stdinText === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    let out = "";
    let err = "";
    ps.stdout.on("data", (d) => { out += d.toString("utf8"); });
    ps.stderr.on("data", (d) => { err += d.toString("utf8"); });
    ps.on("exit", (code) => resolve({ code, out, err }));
    if (stdinText !== undefined) ps.stdin.end(stdinText, "utf8");
  });
}

async function issueToken(reveal) {
  const cfg = JSON.parse(readFileSync(CONFIG_PATH, "utf8"));
  const token = "whlm_" + randomBytes(32).toString("base64url");
  const hash = sha256hex(token);
  const fullUrl = `${cfg.baseUrl}?token=${token}`;

  cfg.tokenSha256 = hash;
  cfg.tokenFingerprint = hash.slice(0, 12);
  cfg.tokenIssuedAt = new Date().toISOString();
  writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", "utf8");

  // Clipboard only, and only after confirming the write actually landed.
  // A fire-and-forget child loses the value when this process exits.
  const set = await runPowerShell("Set-Clipboard -Value ([Console]::In.ReadToEnd())", fullUrl);
  const readBack = set.code === 0 ? await runPowerShell("Get-Clipboard -Raw") : { out: "" };
  const clipboardOk = readBack.out.trim() === fullUrl;

  console.log("token issued");
  console.log(`fingerprint : ${cfg.tokenFingerprint}`);
  console.log(`baseUrl     : ${cfg.baseUrl}`);
  console.log(`clipboard   : ${clipboardOk ? "verified (full URL is on the clipboard)" : "FAILED — value did not land"}`);

  if (!clipboardOk) {
    console.log("");
    console.log("The clipboard write could not be confirmed. Run this in your own PowerShell window instead,");
    console.log("where the shell stays alive:");
    console.log(`  cd ${DIR}`);
    console.log("  node server.js --issue-token");
    console.log("If it still fails, use --reveal to print the URL here, paste it into Gemini, then clear");
    console.log("this terminal's scrollback. Never paste it into a chat, issue, or log.");
  }

  if (reveal) {
    console.log("");
    console.log("--- REVEALED (paste into Gemini, then clear your scrollback) ---");
    console.log(fullUrl);
    console.log("--- end ---");
  } else {
    console.log("next        : paste the clipboard value into the Gemini custom app field, then run: node server.js");
  }
}


function makeRateLimiter() {
  const hits = new Map();
  return (key) => {
    const now = Date.now();
    const entry = hits.get(key);
    if (!entry || now - entry.start >= RATE_WINDOW_MS) {
      hits.set(key, { start: now, count: 1 });
      if (hits.size > 2048) for (const [k, v] of hits) if (now - v.start >= RATE_WINDOW_MS) hits.delete(k);
      return true;
    }
    entry.count += 1;
    return entry.count <= RATE_MAX;
  };
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > BODY_LIMIT) throw new Error("BODY_TOO_LARGE");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function matchesToolPattern(pattern, name) {
  if (typeof pattern !== "string" || !pattern || typeof name !== "string" || !name) return false;
  if (pattern === name) return true;
  if (pattern.endsWith("*")) return name.startsWith(pattern.slice(0, -1));
  return false;
}

function toolAllowed(name, cfg) {
  if (typeof name !== "string" || !name) return false;
  if (cfg.denyTools.some((p) => matchesToolPattern(p, name))) return false;
  return cfg.allowTools.some((p) => matchesToolPattern(p, name));
}

// Returns the offending {id, name} for a disallowed tools/call, or null.
function findDisallowedCall(buf, cfg) {
  if (!buf.length) return null;
  let parsed;
  try {
    parsed = JSON.parse(buf.toString("utf8"));
  } catch {
    return null; // not JSON-RPC; let upstream judge it
  }
  for (const msg of Array.isArray(parsed) ? parsed : [parsed]) {
    if (!msg || msg.method !== "tools/call") continue;
    const name = msg.params && typeof msg.params.name === "string" ? msg.params.name : "";
    if (!toolAllowed(name, cfg)) return { id: msg.id ?? null, name: name || "<missing>" };
  }
  return null;
}

// True when the request body contains a tools/list message. A request that merely
// lists 266 tools is not a security event, but it is a context-cost event: the model
// pays for every tool it can see, even the ones the policy above would refuse to run.
function isToolsListRequest(buf) {
  if (!buf.length) return false;
  let parsed;
  try {
    parsed = JSON.parse(buf.toString("utf8"));
  } catch {
    return false;
  }
  for (const msg of Array.isArray(parsed) ? parsed : [parsed]) {
    if (msg && msg.method === "tools/list") return true;
  }
  return false;
}

// ------------------------------------------------------------- Federated Local Bridges (Custom Tools)

const bridgeSessions = new Map(); // bridgeName -> { sessionId: string | null }
let bridgeToolRegistry = new Map(); // exposedToolName -> { bridge, tool, originalName }
let upstreamToolCatalog = []; // cached Core tool definitions (populated on tools/list)
let bridgeLastRefreshAt = 0;
let bridgeRefreshInFlight = null;

// ------------------------------------------------------------- Compact Mode (Lazy Tool Discovery, inspired by openai/mcpfs)

const TOOL_CATEGORIES = Object.freeze({
  // core: file (18)
  file_read: "file", file_write: "file", file_write_atomic: "file", file_create_exclusive: "file",
  file_edit: "file", file_list: "file", file_search: "file", file_search_ripgrep: "file",
  file_preview: "file", file_tail: "file", file_hash: "file", file_inspect_batch: "file",
  file_compare: "file", file_copy: "file", file_move: "file", file_delete_safe: "file",
  file_provenance_lookup: "file", directory_manifest: "file",
  // core: system (12)
  system_info: "system", system_open: "system", memory_info: "system", gpu_info: "system",
  process_list: "system", process_kill: "system", process_resource_monitor: "system", port_check: "system",
  service_list: "system", service_status: "system", service_control: "system", eventlog_query: "system",
  // core: terminal (8)
  terminal_run: "terminal", terminal_task_start: "terminal", terminal_task_list: "terminal",
  terminal_task_logs: "terminal", terminal_task_send: "terminal", terminal_task_kill: "terminal",
  command_run: "terminal", command_wait: "terminal",
  // core: data (6)
  archive_zip: "data", archive_unzip: "data", archive_list: "data",
  pdf_generate: "data", json_parse_strict: "data", json_canonical_hash: "data",
  // core: desktop (4)
  clipboard_get: "desktop", clipboard_set: "desktop", screen_capture: "desktop", notification_send: "desktop",
  // core: winhelm (4)
  winhelm_status: "winhelm", winhelm_job_status: "winhelm", session_current: "winhelm", session_audit_search: "winhelm",
  // core: git (3)
  git_status_structured: "git", git_diff_structured: "git", git_log_structured: "git",
  // core: network (3)
  http_ping: "network", http_request: "network", network_info: "network",
  // opencode-serve (20)
  ocs_delegate: "ocs-session", ocs_session_wait: "ocs-session", ocs_session_list: "ocs-session",
  ocs_session_diff: "ocs-session", ocs_session_messages: "ocs-session", ocs_session_reply: "ocs-session",
  ocs_session_abort: "ocs-session", ocs_agent_list: "ocs-session",
  ocs_pty_list: "ocs-pty", ocs_pty_create: "ocs-pty", ocs_pty_read: "ocs-pty",
  ocs_pty_write: "ocs-pty", ocs_pty_remove: "ocs-pty",
  ocs_worktree_list: "ocs-worktree", ocs_worktree_create: "ocs-worktree", ocs_worktree_remove: "ocs-worktree",
  ocs_status: "ocs-server", ocs_openapi_sync: "ocs-server", ocs_api_call: "ocs-server", ocs_fs_find: "ocs-server",
});

const TOOL_TAGS = Object.freeze({
  archive_list: "zip apk jar aab list entries",
  archive_zip: "zip compress archive",
  archive_unzip: "zip extract decompress archive",
  file_hash: "hash sha256 md5 checksum",
  file_inspect_batch: "hash sha256 metadata batch stat",
  json_canonical_hash: "hash sha256 json canonical",
  port_check: "network listen tcp port",
  directory_manifest: "hash manifest tree snapshot",
  oc_read: "fast read file lines",
  oc_edit: "fast edit fuzzy patch",
  oc_grep: "fast regex search ripgrep",
  fastsh_run_batch: "fast batch parallel rg fd jq",
});

function resolveToolCategory(name, source) {
  if (TOOL_CATEGORIES[name]) return TOOL_CATEGORIES[name];
  if (source === "opencode-tools" || name.startsWith("oc_")) return "opencode-tools";
  if (source === "fastsh" || name.startsWith("fastsh_")) return "fastsh";
  if (source === "browse" || name.startsWith("browse_")) return "browse";
  if (name.startsWith("ocs_pty_")) return "ocs-pty";
  if (name.startsWith("ocs_worktree_")) return "ocs-worktree";
  if (name.startsWith("ocs_session_") || name === "ocs_delegate" || name === "ocs_agent_list") return "ocs-session";
  if (name.startsWith("ocs_")) return "ocs-server";
  if (name.startsWith("file_")) return "file";
  if (name.startsWith("git_")) return "git";
  if (name.startsWith("terminal_") || name.startsWith("command_")) return "terminal";
  if (name.startsWith("archive_") || name.startsWith("json_")) return "data";
  if (name.startsWith("http_") || name.startsWith("network_")) return "network";
  return source || "other";
}

const COMPACT_META_TOOLS = [
  {
    name: "tool_search",
    description:
      "Search all available WinHelm Core and bridged MCP tools (oc_*, ocs_*, browse_*, fastsh_*) by keyword, source, category, or readOnly flag without loading all schemas. Call tool_describe for full inputSchema, then tool_call to execute.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Case-insensitive keyword(s) matching tool name, description, category, or tags (omit to list all)." },
        source: { type: "string", description: "Optional filter: 'core' or a bridge name ('opencode-tools', 'opencode-serve', 'fastsh', 'browse')." },
        category: { type: "string", description: "Optional filter: 'file', 'system', 'terminal', 'data', 'desktop', 'winhelm', 'git', 'network', 'ocs-session', 'ocs-pty', 'ocs-worktree', 'ocs-server'." },
        readOnly: { type: "boolean", description: "Optional filter: true for read-only tools only, false for mutating tools only." },
        limit: { type: "integer", minimum: 1, maximum: 100, description: "Max results to return (default: 25)." },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tool_describe",
    description:
      "Return the full description, annotations, and JSON inputSchema for one or more tools by exact name.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Single tool name to inspect." },
        names: { type: "array", items: { type: "string" }, description: "Multiple tool names to inspect in one call." },
      },
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tool_call",
    description:
      "Execute any allowed WinHelm Core or bridged MCP tool by exact name with its arguments object. Enforces the same gateway allowlist/denylist and routing as full /mcp mode.",
    inputSchema: {
      type: "object",
      required: ["name"],
      properties: {
        name: { type: "string", description: "Exact tool name (e.g. 'oc_read', 'fastsh_run_batch', 'git_status_structured')." },
        arguments: { type: "object", description: "Tool arguments matching the tool's inputSchema." },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
];

function getCombinedAllowedCatalog(cfg) {
  const entries = [];
  const seen = new Set();
  for (const tool of upstreamToolCatalog) {
    if (!tool || !tool.name || seen.has(tool.name)) continue;
    if (!toolAllowed(tool.name, cfg)) continue;
    seen.add(tool.name);
    entries.push({ source: "core", tool });
  }
  for (const [exposedName, entry] of bridgeToolRegistry.entries()) {
    if (!exposedName || seen.has(exposedName)) continue;
    if (!toolAllowed(exposedName, cfg)) continue;
    seen.add(exposedName);
    entries.push({ source: entry.bridge.name, tool: entry.tool });
  }
  return entries;
}

function handleCompactMetaTool(parsedBody, cfg) {
  const metaName = parsedBody?.params?.name;
  const args = parsedBody?.params?.arguments && typeof parsedBody.params.arguments === "object"
    ? parsedBody.params.arguments
    : {};
  const id = parsedBody?.id ?? null;

  if (metaName === "tool_search") {
    const query = typeof args.query === "string" ? args.query.trim().toLowerCase() : "";
    const terms = query ? query.split(/\s+/).filter(Boolean) : [];
    const sourceFilter = typeof args.source === "string" ? args.source.trim().toLowerCase() : "";
    const categoryFilter = typeof args.category === "string" ? args.category.trim().toLowerCase() : "";
    const readOnlyFilter = typeof args.readOnly === "boolean" ? args.readOnly : null;
    const limit = Math.min(Math.max(Number.isInteger(args.limit) ? args.limit : 25, 1), 100);
    const catalog = getCombinedAllowedCatalog(cfg);
    const categories = {};
    const enriched = catalog.map(({ source, tool }) => {
      const category = resolveToolCategory(tool.name, source);
      const readOnly = Boolean(tool.annotations?.readOnlyHint);
      categories[category] = (categories[category] || 0) + 1;
      return { source, category, readOnly, tool };
    });
    const matches = enriched.filter(({ source, category, readOnly, tool }) => {
      if (sourceFilter && source.toLowerCase() !== sourceFilter) return false;
      if (categoryFilter && category.toLowerCase() !== categoryFilter) return false;
      if (readOnlyFilter !== null && readOnly !== readOnlyFilter) return false;
      if (terms.length === 0) return true;
      const tags = TOOL_TAGS[tool.name] || "";
      const hay = `${tool.name} ${tool.description ?? ""} ${source} ${category} ${tags}`.toLowerCase();
      return terms.every((t) => hay.includes(t));
    });
    const payload = {
      totalAvailable: catalog.length,
      matched: matches.length,
      returned: Math.min(matches.length, limit),
      categories,
      tools: matches.slice(0, limit).map(({ source, category, readOnly, tool }) => ({
        name: tool.name,
        source,
        category,
        readOnly,
        description: String(tool.description ?? "").slice(0, 140),
      })),
    };
    return {
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }] },
    };
  }

  if (metaName === "tool_describe") {
    const requested = [];
    if (typeof args.name === "string" && args.name.trim()) requested.push(args.name.trim());
    if (Array.isArray(args.names)) {
      for (const n of args.names) {
        if (typeof n === "string" && n.trim() && !requested.includes(n.trim())) requested.push(n.trim());
      }
    }
    if (requested.length === 0) {
      return {
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: "Provide 'name' or non-empty 'names' array." }] },
      };
    }
    const byName = new Map(getCombinedAllowedCatalog(cfg).map((e) => [e.tool.name, e]));
    const found = [];
    const notFound = [];
    for (const n of requested) {
      const hit = byName.get(n);
      if (hit) found.push({ source: hit.source, ...hit.tool });
      else notFound.push(n);
    }
    return {
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text: JSON.stringify({ tools: found, notFound }, null, 2) }] },
    };
  }

  return null;
}

function parseRpcResponseText(raw, contentType = "") {
  if (String(contentType).includes("text/event-stream")) {
    const sep = raw.includes("\r\n\r\n") ? "\r\n\r\n" : "\n\n";
    for (const frame of raw.split(sep)) {
      const dataLines = frame
        .split(/\r?\n/)
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).replace(/^ /, ""));
      if (!dataLines.length) continue;
      try {
        const obj = JSON.parse(dataLines.join("\n"));
        if (obj && ("result" in obj || "error" in obj)) return obj;
      } catch {}
    }
    throw new Error("No JSON-RPC result frame in SSE response");
  }
  return JSON.parse(raw);
}

function httpPostJson(port, urlPath, headers, bodyObj, timeoutMs = 30_000) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(bodyObj), "utf8");
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: urlPath,
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          "content-length": String(payload.length),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on("data", (chunk) => {
          size += chunk.length;
          if (size > RESPONSE_LIMIT) {
            res.destroy();
            reject(new Error("BRIDGE_RESPONSE_TOO_LARGE"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode ?? 502,
            headers: res.headers,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
        res.on("error", reject);
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error("BRIDGE_TIMEOUT")));
    req.on("error", reject);
    req.end(payload);
  });
}

async function initBridgeSession(bridge) {
  const port = Number(bridge.listenPort);
  const authHeaders = {};
  if (bridge.requireAuth) {
    const tok = (typeof bridge.authToken === "string" && bridge.authToken.trim()) || getUpstreamAuthToken();
    if (tok) authHeaders["authorization"] = `Bearer ${tok}`;
  }
  const initRes = await httpPostJson(
    port,
    "/mcp",
    authHeaders,
    {
      jsonrpc: "2.0",
      id: `init_${Date.now()}`,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "winhelm-console-gateway", version: "1.0.0" },
      },
    },
    10_000,
  );
  if (initRes.statusCode >= 400) {
    throw new Error(`Bridge ${bridge.name} initialize HTTP ${initRes.statusCode}`);
  }
  const sid = typeof initRes.headers["mcp-session-id"] === "string" ? initRes.headers["mcp-session-id"].trim() : null;
  bridgeSessions.set(bridge.name, { sessionId: sid });
  // Best-effort notifications/initialized
  await httpPostJson(
    port,
    "/mcp",
    { ...authHeaders, ...(sid ? { "mcp-session-id": sid } : {}) },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    5_000,
  ).catch(() => {});
  return sid;
}

async function callBridgeRpc(bridge, rpcPayload, allowRetry = true) {
  const port = Number(bridge.listenPort);
  const authHeaders = {};
  if (bridge.requireAuth) {
    const tok = (typeof bridge.authToken === "string" && bridge.authToken.trim()) || getUpstreamAuthToken();
    if (tok) authHeaders["authorization"] = `Bearer ${tok}`;
  }
  let state = bridgeSessions.get(bridge.name);
  if (!state) {
    await initBridgeSession(bridge);
    state = bridgeSessions.get(bridge.name);
  }
  const res = await httpPostJson(
    port,
    "/mcp",
    { ...authHeaders, ...(state?.sessionId ? { "mcp-session-id": state.sessionId } : {}) },
    rpcPayload,
    60_000,
  );
  if (res.statusCode === 404 && allowRetry) {
    bridgeSessions.delete(bridge.name);
    return callBridgeRpc(bridge, rpcPayload, false);
  }
  if (res.statusCode >= 400) {
    throw new Error(`Bridge ${bridge.name} HTTP ${res.statusCode}: ${res.text.slice(0, 200)}`);
  }
  return parseRpcResponseText(res.text, res.headers["content-type"]);
}

async function refreshBridgeTools(cfg, force = false) {
  const now = Date.now();
  if (!force && now - bridgeLastRefreshAt < 15_000) return bridgeToolRegistry;
  if (bridgeRefreshInFlight) return bridgeRefreshInFlight;

  bridgeRefreshInFlight = (async () => {
    const exposedBridges = Array.isArray(cfg.localBridges)
      ? cfg.localBridges.filter((b) => b && b.enabled !== false && b.exposeInMainGateway === true && Number(b.listenPort) > 0)
      : [];
    const nextRegistry = new Map();
    for (const bridge of exposedBridges) {
      try {
        const reply = await callBridgeRpc(bridge, {
          jsonrpc: "2.0",
          id: `list_${Date.now()}`,
          method: "tools/list",
          params: {},
        });
        const tools = Array.isArray(reply?.result?.tools) ? reply.result.tools : [];
        const prefix = typeof bridge.toolPrefix === "string" ? bridge.toolPrefix.trim() : "";
        for (const t of tools) {
          if (!t || typeof t.name !== "string" || !t.name) continue;
          const exposedName = prefix && !t.name.startsWith(prefix) ? `${prefix}${t.name}` : t.name;
          if (!nextRegistry.has(exposedName)) {
            nextRegistry.set(exposedName, {
              bridge,
              originalName: t.name,
              tool: { ...t, name: exposedName },
            });
          }
        }
      } catch (err) {
        console.log(`${new Date().toISOString()} bridge tools/list skipped (${safeLog(bridge.name)}): ${safeLog(err?.message ?? err)}`);
      }
    }
    bridgeToolRegistry = nextRegistry;
    bridgeLastRefreshAt = Date.now();
    return bridgeToolRegistry;
  })().finally(() => {
    bridgeRefreshInFlight = null;
  });

  return bridgeRefreshInFlight;
}

// Filter one JSON-RPC object in place and merge exposed bridge tools. Returns
// { removed, added } when the object carried a tools array, or null otherwise.
function filterToolObject(obj, cfg, compact = false) {
  if (!obj || typeof obj !== "object") return null;
  const result = obj.result;
  if (!result || !Array.isArray(result.tools)) return null;
  upstreamToolCatalog = result.tools.filter((tool) => tool && tool.name);
  const before = result.tools.length;
  result.tools = result.tools.filter((tool) => toolAllowed(tool && tool.name, cfg));
  const removed = before - result.tools.length;
  const seen = new Set(result.tools.map((t) => t && t.name).filter(Boolean));
  let added = 0;
  for (const [exposedName, entry] of bridgeToolRegistry.entries()) {
    if (seen.has(exposedName)) continue;
    if (!toolAllowed(exposedName, cfg)) continue;
    seen.add(exposedName);
    result.tools.push(entry.tool);
    added += 1;
  }
  if (compact) {
    result.tools = COMPACT_META_TOOLS;
  }
  return { removed, added };
}

// A JSON-RPC batch is an array of messages. Filtering only single objects would leave a
// batched tools/list unfiltered, which leaks every denied tool name to the client.
function filterToolPayload(value, cfg, compact = false) {
  if (Array.isArray(value)) {
    let removed = 0;
    let added = 0;
    let matched = false;
    for (const msg of value) {
      const delta = filterToolObject(msg, cfg, compact);
      if (delta) {
        matched = true;
        removed += delta.removed;
        added += delta.added;
      }
    }
    return matched ? { removed, added } : null;
  }
  return filterToolObject(value, cfg, compact);
}

// tools/list arrives as an SSE frame (`event: message` + `data: {...}`), not as a
// plain JSON body. Only the data payload is rewritten; every other line is preserved
// so the frame stays valid SSE for the client.
function filterSseTools(text, cfg, compact = false) {
  const sep = text.includes("\r\n\r\n") ? "\r\n\r\n" : "\n\n";
  const nl = sep === "\r\n\r\n" ? "\r\n" : "\n";
  let removed = 0;
  let added = 0;
  const frames = text.split(sep).map((frame) => {
    if (!frame.trim()) return frame;
    const lines = frame.split(nl);
    let first = -1;
    let last = -1;
    const dataLines = [];
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].startsWith("data:")) continue;
      if (first === -1) first = i;
      last = i;
      dataLines.push(lines[i].slice(5).replace(/^ /, ""));
    }
    if (first === -1) return frame;
    let obj;
    try {
      obj = JSON.parse(dataLines.join("\n"));
    } catch {
      return frame;
    }
    const delta = filterToolPayload(obj, cfg, compact);
    if (!delta) return frame;
    removed += delta.removed;
    added += delta.added;
    const rebuilt = lines.slice(0, first).concat([`data: ${JSON.stringify(obj)}`], lines.slice(last + 1));
    return rebuilt.join(nl);
  });
  return { text: frames.join(sep), removed, added };
}


function forward(req, res, cfg, upstreamPath, body, filterTools = false, compact = false) {
  const headers = {};
  for (const [key, value] of Object.entries(req.headers)) {
    // Drop our own credential, hop-by-hop headers, forwarding headers, cookies, and negotiation we do not need.
    if ([
      "host", "authorization", "cookie", "content-length", "content-encoding",
      "connection", "keep-alive", "transfer-encoding", "accept-encoding",
      "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded",
      "proxy-authorization", "proxy-connection", "te", "trailer", "upgrade",
    ].includes(key)) continue;
    headers[key] = value;
  }
  if (body.length) headers["content-length"] = String(body.length);
  const upstreamToken = getUpstreamAuthToken();
  if (upstreamToken) {
    headers["authorization"] = `Bearer ${upstreamToken}`;
  }

  const passThrough = (upRes) => {
    const out = {};
    for (const [key, value] of Object.entries(upRes.headers)) {
      if (["connection", "keep-alive", "transfer-encoding"].includes(key)) continue;
      out[key] = value;
    }
    return out;
  };

  const upstream = new URL(cfg.upstreamUrl);
  const call = http.request(
    { hostname: upstream.hostname, port: upstream.port, path: upstreamPath, method: req.method, headers },
    (upRes) => {
      if (!filterTools) {
        res.writeHead(upRes.statusCode ?? 502, passThrough(upRes));
        upRes.pipe(res);
        return;
      }

      // Buffered path: only for tools/list, where the whole payload must be rewritten.
      const chunks = [];
      let size = 0;
      upRes.on("data", (chunk) => {
        size += chunk.length;
        if (size > RESPONSE_LIMIT) {
          upRes.destroy();
          if (!res.headersSent) {
            res.writeHead(502, { "content-type": "application/json" });
            res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: "UPSTREAM_RESPONSE_TOO_LARGE" }, id: null }));
          }
          return;
        }
        chunks.push(chunk);
      });
      upRes.on("end", () => {
        if (res.headersSent) return;
        const raw = Buffer.concat(chunks).toString("utf8");
        const contentType = String(upRes.headers["content-type"] ?? "");
        let out = raw;
        let removed = 0;
        let added = 0;
        if (contentType.includes("text/event-stream")) {
          const filtered = filterSseTools(raw, cfg, compact);
          out = filtered.text;
          removed = filtered.removed;
          added = filtered.added;
        } else {
          try {
            const obj = JSON.parse(raw);
            const delta = filterToolPayload(obj, cfg, compact);
            if (delta) {
              out = JSON.stringify(obj);
              removed = delta.removed;
              added = delta.added;
            }
          } catch {
            // Not JSON after all: forward unchanged rather than corrupting the payload.
          }
        }
        if (removed > 0 || added > 0 || compact) {
          console.log(`${new Date().toISOString()} tools/list rewritten${compact ? " [compact=3]" : ""}: -${removed} +${added} tools (allow=${cfg.allowTools.length} deny=${cfg.denyTools.length})`);
        }
        const payload = Buffer.from(out, "utf8");
        const outHeaders = passThrough(upRes);
        delete outHeaders["content-length"];
        outHeaders["content-length"] = String(payload.length);
        res.writeHead(upRes.statusCode ?? 502, outHeaders);
        res.end(payload);
      });
      upRes.on("error", () => {
        if (!res.headersSent) {
          res.writeHead(502, { "content-type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: "UPSTREAM_UNAVAILABLE" }, id: null }));
        }
      });
    },
  );
  call.setTimeout(30_000, () => call.destroy(new Error("UPSTREAM_TIMEOUT")));
  call.on("error", () => {
    if (!res.headersSent) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: "UPSTREAM_UNAVAILABLE" }, id: null }));
    } else {
      res.end();
    }
  });
  call.end(body.length ? body : undefined);
}

async function main() {
  if (process.argv.includes("--issue-token")) return issueToken(process.argv.includes("--reveal"));

  let cfg = loadConfig();
  let lastConfigReloadAt = Date.now();
  const getFreshConfig = () => {
    const now = Date.now();
    if (now - lastConfigReloadAt > 1500) {
      try {
        cfg = loadConfig();
      } catch {}
      lastConfigReloadAt = now;
    }
    return cfg;
  };
  const rateOk = makeRateLimiter();
  const oauthEnabled = Boolean(cfg.oauth?.enabled);
  const expected = cfg.tokenSha256 ? Buffer.from(cfg.tokenSha256, "hex") : null;

  const tokenMatches = (candidate) => {
    if (!expected) return false;
    if (typeof candidate !== "string" || !candidate) return false;
    const actual = Buffer.from(sha256hex(candidate), "hex");
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  };

  let oauth = null;
  if (oauthEnabled) {
    const { RegistrationStore } = await import("./oauth/r7_store.mjs");
    const { createOAuthLayer } = await import("./oauth-layer.js");
    const storePath = cfg.oauth.storePath
      ? resolve(DIR, cfg.oauth.storePath)
      : join(DIR, "oauth-store.json");
    oauth = createOAuthLayer({
      store: new RegistrationStore({ storePath }),
      authority: cfg.oauth.authority,
      authorities: cfg.oauth.authorities,
      clientIds: cfg.oauth.clientIds,
      getClientIds: () => getFreshConfig().oauth?.clientIds ?? [],
    });
    console.log(`oauth      : enabled, authority=${cfg.oauth.authority}, allowed=${oauth.allowedAuthorities.join(",")}, clients=${cfg.oauth.clientIds.join(",")}`);
    console.log(`oauth store: ${storePath}`);
  } else {
    console.log("oauth      : disabled (query token only)");
  }

  const clientIpFromReq = (req) => {
    const remote = req.socket.remoteAddress ?? "unknown";
    const isLoopback = remote === "127.0.0.1" || remote === "::1" || remote === "::ffff:127.0.0.1";
    if (isLoopback) {
      const xff = req.headers["x-forwarded-for"];
      const raw = Array.isArray(xff) ? xff[0] : xff;
      if (typeof raw === "string" && raw.trim()) {
        const parts = raw.split(",").map((s) => s.trim()).filter(Boolean);
        if (parts.length) return parts[parts.length - 1];
      }
    }
    return remote;
  };

  const server = http.createServer(async (req, res) => {
    // A single bad request must never take the process down: there is no auto-restart,
    // and this listener is on a public port.
    try {
    const ip = clientIpFromReq(req);
    const url = new URL(req.url ?? "/", "https://gateway.invalid");

    if (url.pathname === "/healthz") {
      // Liveness only. This endpoint sits on the public path, so it must not disclose
      // the upstream URL or whether OAuth is enabled to an unauthenticated caller.
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    // OAuth/discovery routes (and the bootstrap HTML handoff) are handled here when
    // enabled. When disabled they fall through to the 404 below, so the earlier
    // no-OAuth posture is preserved by configuration alone.
    if (oauth && (url.pathname.startsWith("/oauth/") || url.pathname.startsWith("/.well-known/"))) {
      // These routes are unauthenticated, so they must be limited too — otherwise the
      // OAuth surface is an unthrottled way to force store writes and lock contention.
      if (!rateOk(`ip:${ip}`)) {
        res.writeHead(429, { "content-type": "application/json", "retry-after": "60" });
        res.end(JSON.stringify({ error: "rate_limited" }));
        return;
      }
      const startedAt = Date.now();
      res.on("finish", () => {
        console.log(`${new Date().toISOString()} ${ip} ${req.method} ${url.pathname} ${res.statusCode} ${Date.now() - startedAt}ms oauth`);
      });
      if (await oauth.handle(req, res, url)) return;
    }

    const bearer = /^Bearer +(\S+)$/i.exec(req.headers.authorization ?? "");
    const bearerValue = bearer ? bearer[1] : null;

    // Authenticate first, then rate limit by the identity that actually authenticated.
    // Bucketing by IP alone would be useless behind the ingress (every request arrives
    // from 127.0.0.1), so one abusive client would starve the owner. An unauthenticated
    // caller still gets its own IP bucket, which is what stops brute force.
    let authorized = false;
    let authMode = "none";
    if (oauth && bearerValue) {
      const grant = await oauth.authenticateBearer(bearerValue, req);
      if (grant) {
        authorized = true;
        authMode = "oauth";
      }
    }
    // Query-token mode is opt-in and off by default once OAuth is enabled.
    const allowQuery = oauthEnabled ? cfg.allowQueryToken === true : true;
    if (!authorized && allowQuery) {
      const presented = url.searchParams.get("token") ?? bearerValue;
      if (tokenMatches(presented)) {
        authorized = true;
        authMode = "query-token";
      }
    }

    if (!authorized) {
      // Unauthenticated callers share one IP bucket; the owner's authenticated traffic
      // does not, so an abusive client cannot starve it.
      if (!rateOk(`ip:${ip}`)) {
        res.writeHead(429, { "content-type": "application/json", "retry-after": "60" });
        res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: "RATE_LIMITED" }, id: null }));
        return;
      }
      const challenge = oauth
        ? `Bearer realm="winhelm", resource_metadata="${oauth.resolveAuthority(req)}/.well-known/oauth-protected-resource"`
        : 'Bearer realm="winhelm"';
      console.log(`${new Date().toISOString()} ${safeLog(ip)} ${safeLog(req.method)} ${safeLog(url.pathname)} 401 UNAUTHORIZED hasAuth=${Boolean(req.headers.authorization)}`);
      res.writeHead(401, { "content-type": "application/json", "www-authenticate": challenge });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32001, message: "UNAUTHORIZED" }, id: null }));
      return;
    }
    void authMode;

    // Bucket authenticated traffic by the credential itself.
    const rateKey = authMode === "oauth"
      ? `tok:${sha256hex(bearerValue ?? "")}`
      : `qtok:${sha256hex(cfg.tokenSha256 ?? "")}`;
    if (!rateOk(rateKey)) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "60" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: "RATE_LIMITED" }, id: null }));
      return;
    }

    if (req.headers["content-encoding"] && req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(415, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32600, message: "UNSUPPORTED_CONTENT_ENCODING" }, id: null }));
      return;
    }

    let body;
    try {
      body = req.method === "GET" || req.method === "HEAD" ? Buffer.alloc(0) : await readBody(req);
    } catch (err) {
      const tooLarge = err.message === "BODY_TOO_LARGE";
      res.writeHead(tooLarge ? 413 : 400, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32000, message: err.message }, id: null }));
      return;
    }

    let parsedBody = null;
    if (req.method === "POST" && body.length > 0) {
      try {
        parsedBody = JSON.parse(body.toString("utf8"));
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32700, message: "INVALID_JSON" }, id: null }));
        return;
      }
    }

    const liveCfg = getFreshConfig();
    const isCompactMode = url.searchParams.get("mode") === "compact"
      || url.pathname === "/mcp-compact"
      || url.pathname === "/compact"
      || liveCfg.compactMode === true;

    // In compact mode, handle meta-tools (tool_search / tool_describe) directly
    // and unwrap tool_call so it flows through normal allowlist/bridge/upstream routing.
    if (isCompactMode && parsedBody && !Array.isArray(parsedBody) && parsedBody.method === "tools/call") {
      const metaName = parsedBody.params && typeof parsedBody.params.name === "string" ? parsedBody.params.name : "";
      if (metaName === "tool_search" || metaName === "tool_describe") {
        await refreshBridgeTools(liveCfg, false);
        const reply = handleCompactMetaTool(parsedBody, liveCfg);
        const sessionHeader = req.headers["mcp-session-id"];
        const outHeaders = { "content-type": "application/json" };
        if (typeof sessionHeader === "string" && sessionHeader.trim()) {
          outHeaders["mcp-session-id"] = sessionHeader.trim();
        }
        console.log(`${new Date().toISOString()} ${safeLog(ip)} ${safeLog(req.method)} ${safeLog(url.pathname)} 200 [compact] meta=${safeLog(metaName)}`);
        res.writeHead(200, outHeaders);
        res.end(JSON.stringify(reply));
        return;
      }
      if (metaName === "tool_call") {
        const innerArgs = parsedBody.params?.arguments && typeof parsedBody.params.arguments === "object"
          ? parsedBody.params.arguments
          : {};
        const targetName = typeof innerArgs.name === "string" ? innerArgs.name.trim() : "";
        const targetArgs = innerArgs.arguments && typeof innerArgs.arguments === "object" ? innerArgs.arguments : {};
        if (!targetName || targetName === "tool_call" || targetName === "tool_search" || targetName === "tool_describe") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({
            jsonrpc: "2.0",
            id: parsedBody.id ?? null,
            error: { code: -32602, message: "INVALID_TOOL_CALL_TARGET", data: { tool: targetName || "<missing>" } },
          }));
          return;
        }
        parsedBody = {
          ...parsedBody,
          params: { name: targetName, arguments: targetArgs },
        };
        body = Buffer.from(JSON.stringify(parsedBody), "utf8");
      }
    }

    const blocked = findDisallowedCall(body, liveCfg);
    if (blocked) {
      console.log(`${new Date().toISOString()} ${safeLog(ip)} ${safeLog(req.method)} ${safeLog(url.pathname)} 200 tool=${safeLog(blocked.name)} DENIED`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        jsonrpc: "2.0",
        id: blocked.id,
        error: { code: -32001, message: "TOOL_NOT_ALLOWED", data: { tool: blocked.name } },
      }));
      return;
    }

    const toolsListReq = isToolsListRequest(body);
    if (toolsListReq) {
      await refreshBridgeTools(liveCfg, false);
    }

    // Route tools/call targeting an exposed Local Bridge directly to that bridge
    if (parsedBody && !Array.isArray(parsedBody) && parsedBody.method === "tools/call") {
      const requestedName = parsedBody.params && typeof parsedBody.params.name === "string" ? parsedBody.params.name : "";
      if (requestedName && !bridgeToolRegistry.has(requestedName)) {
        await refreshBridgeTools(liveCfg, false);
      }
      const targetEntry = requestedName ? bridgeToolRegistry.get(requestedName) : undefined;
      if (targetEntry) {
        res.on("close", () => {
          console.log(`${new Date().toISOString()} ${ip} ${req.method} ${url.pathname} ${res.statusCode} bridge=${targetEntry.bridge.name} tool=${requestedName}`);
        });
        try {
          const forwardedMsg = {
            ...parsedBody,
            params: { ...(parsedBody.params || {}), name: targetEntry.originalName },
          };
          const reply = await callBridgeRpc(targetEntry.bridge, forwardedMsg);
          const sessionHeader = req.headers["mcp-session-id"];
          const outHeaders = { "content-type": "application/json" };
          if (typeof sessionHeader === "string" && sessionHeader.trim()) {
            outHeaders["mcp-session-id"] = sessionHeader.trim();
          }
          res.writeHead(200, outHeaders);
          res.end(JSON.stringify(reply));
        } catch (bridgeErr) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({
            jsonrpc: "2.0",
            id: parsedBody.id ?? null,
            error: {
              code: -32000,
              message: `BRIDGE_CALL_FAILED (${targetEntry.bridge.name}): ${bridgeErr?.message ?? bridgeErr}`,
            },
          }));
        }
        return;
      }
    }

    // Always forward to the configured upstream endpoint, whatever mount path the public
    // origin uses (/lnwjud, /lnwjud/mcp, or /). This removes a whole class of routing bugs.
    const forwarded = new URLSearchParams(url.searchParams);
    for (const key of ["token", "access_token", "auth", "mode"]) forwarded.delete(key);
    const query = forwarded.toString();
    const upstreamPath = new URL(liveCfg.upstreamUrl).pathname + (query ? `?${query}` : "");

    res.on("close", () => {
      console.log(`${new Date().toISOString()} ${ip} ${req.method} ${url.pathname} ${res.statusCode}`);
    });
    forward(req, res, liveCfg, upstreamPath, body, toolsListReq, isCompactMode);
    } catch (err) {
      console.log(`${new Date().toISOString()} request failed: ${err?.message ?? err}`);
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", error: { code: -32603, message: "INTERNAL_ERROR" }, id: null }));
      } else {
        res.end();
      }
    }
  });

  server.listen(cfg.listenPort, "127.0.0.1", () => {
    console.log(`WinHelm gateway listening on http://127.0.0.1:${cfg.listenPort}`);
    console.log(`upstream  : ${cfg.upstreamUrl}`);
    console.log(`allowTools: ${cfg.allowTools.length} | denyTools: ${cfg.denyTools.length}`);
    console.log(`fingerprint: ${cfg.tokenFingerprint ?? "unknown"}`);
    void refreshBridgeTools(cfg, true).then((reg) => {
      if (reg.size > 0) {
        console.log(`federated : +${reg.size} bridge tools (${[...reg.keys()].join(", ")})`);
      }
    });
  });
}

main().catch((err) => {
  console.error(`error: ${err.message}`);
  process.exitCode = 1;
});

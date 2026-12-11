# 🧭 WinHelm + `oc_*` + `ocs_*` Tool Routing Guide

A unified decision matrix for AI agents connected to **`winhelm-console-gateway`** (`127.0.0.1:18788`), which merges **WinHelm Core** (`18790`), **Mode 1 (`opencode-tools` / `oc_*`)**, and **Mode 2 (`opencode-serve` / `ocs_*`)** into a single MCP endpoint.

---

## 1. Decision Matrix (Pick the Right Tool First)

| Task / Intent | Preferred Tool | Fallback Tool | Why / Key Advantage |
| :--- | :--- | :--- | :--- |
| **Multi-file inspection, batch search, or chained read+edit** | **`oc_execute`** | `oc_glob` + `oc_grep` | Runs async JS/TS in sandbox (`tools.read`, `tools.edit`, `tools.patch`, `tools.glob`, `tools.grep`, `tools.webfetch`); finishes multi-file tasks in **1 round-trip**. |
| **Read text file (with line numbers or tail lines)** | **`oc_read`** | `file_read`, `file_tail` | Supports negative `offset` (e.g., `-50` for trailing lines) and automatically blocks binary files to prevent token waste. |
| **Edit code in a single file** | **`oc_edit`** | `file_edit` | **3-tier fuzzy match** (exact → Unicode quotes/dashes/spaces → trailing whitespace), preserves `CRLF`/`LF` & BOM, atomic multi-edit rollback. |
| **Create, update, move, or delete multiple files atomically** | **`oc_patch`** | `file_write_atomic` | Validates all `@@` hunks in memory before committing across multiple files (`Add File`, `Update File`, `Move to`, `Delete File`). |
| **Find files by glob pattern** | **`oc_glob`** | `file_list` | Sorts results by **most recently modified (`mtime`) first**. |
| **Search text / regex across files** | **`oc_grep`** | `file_search_ripgrep` | Sorts matching files by **most recently modified (`mtime`) first** with 1-based line numbers. |
| **Fetch public web page as Markdown** | **`oc_webfetch`** | `oc_webfetch` (browser) | Converts HTML to clean Markdown via streaming parser. *(Note: blocks `127.0.0.1`/loopback URLs; use `http_request` for local endpoints).* |
| **Write critical config/binary with SHA-256 precondition** | **`file_write_atomic`** | `file_create_exclusive` | Supports `expected_current_sha256` optimistic locking, `expected_absent`, and base64 binary writes. |
| **Run direct executable without shell** | **`command_run`** | `terminal_run` | Direct argv execution without shell escaping bugs; supports async durable `run_id`. |
| **Run PowerShell pipeline / cmdlet** | **`terminal_run`** | `terminal_task_start` | Full PowerShell semantics on the Windows host. |
| **Persistent shell / REPL / dev server across turns** | **`ocs_pty_create`** | `terminal_task_start` | Survives across chat turns; manage via `ocs_pty_list` and clean up with `ocs_pty_remove`. |
| **Isolated Git branch & directory for parallel edits** | **`ocs_worktree_create`** | `git` via `command_run` | Creates an isolated Git worktree via `opencode serve` so experiments never touch the main working tree. |
| **Structured Git status / diff** | **`git_status_structured`** / **`git_diff_structured`** | `command_run` (`git`) | Clean JSON records without CLI text parsing overhead. |
| **Dynamic OpenCode Server REST API call** | **`ocs_openapi_sync`** + **`ocs_api_call`** | `http_request` | Discovers all 200+ routes from `/openapi.json` and auto-attaches `x-opencode-directory` and Basic Auth. |

---

## 2. Operational Caveats & Gotchas

1. **`ocs_worktree_create` — Omit `branch` for New Branches:**
   * OpenCode's `POST /api/worktree` treats `branch` as an **existing Git ref** to check out from. Passing a non-existent branch name fails with `fatal: invalid reference`.
   * **Rule:** Pass `projectID` and `name` only (omit `branch`) so OpenCode auto-creates a new branch and worktree directory.
   * If a repository was initialized (`git init`) *after* `opencode serve` first indexed the folder, evict the cached location first via `ocs_api_call(method="DELETE", path="/api/debug/location", query={"location[directory]": "<path>"})`, then re-run `ocs_worktree_list` to get the Git-backed `projectID`.
2. **Daemon Lifecycle (`opencode serve` on `:4096`):**
   * Mode 1 (`oc_*`) runs standalone via Bun with zero dependency on `opencode serve`.
   * Mode 2 (`ocs_*`) auto-starts `opencode serve` hidden in the background (`windowsHide: true`) on first call using `~/.winhelm/opencode-serve-password`. You do **not** need to open the OpenCode desktop app or terminal manually.
3. **Loopback Fetch Protection (`oc_webfetch` vs `http_request`):**
   * `oc_webfetch` blocks `127.0.0.1` / `localhost` URLs by design. To query local services (`:4096`, `:18788`, `:18789`), use `http_request`, `http_ping`, or `ocs_api_call`.
4. **PTY Cleanup (`ocs_pty_remove`):**
   * Always close temporary PTY sessions with `ocs_pty_remove` when finished so background `pwsh.exe` processes do not accumulate.

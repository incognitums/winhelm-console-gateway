# 🧭 WinHelm + `oc_*` + `ocs_*` + `browse_*` + `fastsh_*` Tool Routing Guide

A unified decision matrix for AI agents connected to **`winhelm-console-gateway`** (`127.0.0.1:18788`), which merges **WinHelm Core** (`18790` — 58 tools), **Mode 1 (`opencode-tools` / `oc_*` — 7 tools)**, **Mode 2 (`opencode-serve` / `ocs_*` — 20 tools)**, **Browser Bridge (`browse_*` — 3 tools)**, and **fastsh (`fastsh_*` — 3 tools)** into a single 91-tool MCP endpoint.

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
| **Fast batched shell, built-in `rg`/`fd`/`slice`/`jq` (<30s)** | **`fastsh_run_batch`** / **`fastsh_run`** (`fastsh_session`) | `terminal_run`, `command_run` | 0ms built-in spawn (avoids ~2–3s PowerShell startup per call); batches multiple independent checks into 1 round-trip. |
| **Run PowerShell pipeline / cmdlet** | **`terminal_run`** | `terminal_task_start` | Full PowerShell semantics on the Windows host. |
| **Persistent shell / REPL / dev server across turns** | **`ocs_pty_create`** (`ocs_pty_read`, `ocs_pty_write`) | `terminal_task_start` | Survives across chat turns; read buffered output with `ocs_pty_read`, send stdin/Ctrl+C via `ocs_pty_write`, manage via `ocs_pty_list` and `ocs_pty_remove`. |
| **Isolated Git branch & directory for parallel edits** | **`ocs_worktree_create`** (`ocs_worktree_remove`) | `git` via `command_run` | Creates an isolated Git worktree via `opencode serve` so experiments never touch the main working tree; clean up with `ocs_worktree_remove`. |
| **Structured Git status / diff** | **`git_status_structured`** / **`git_diff_structured`** | `command_run` (`git`) | Clean JSON records without CLI text parsing overhead. |
| **Dynamic OpenCode Server REST API call** | **`ocs_openapi_sync`** + **`ocs_api_call`** | `http_request` | Discovers all 200+ routes from `/openapi.json` and auto-attaches `x-opencode-directory` and Basic Auth. |
| **List OpenCode agents & configured worker models** | **`ocs_agent_list`** | `ocs_api_call` (`/api/agent`) | Inspects available agents (`build`, `general`, `explore`, `plan`) and active providers/models before delegating tasks. |
| **Delegate coding/analysis subtask to a worker agent** | **`ocs_delegate`** (`ocs_session_wait`, `ocs_session_list`) | `ocs_api_call` (`/api/session`) | Auto-detaches at `15s` if still running; resume/poll across turns with `ocs_session_wait` (`15s` bounded) and list active/idle sessions with `ocs_session_list`. |
| **Monitor, reply to permissions, diff, or abort worker** | **`ocs_session_messages`**, **`ocs_session_reply`**, **`ocs_session_diff`**, **`ocs_session_abort`** | `ocs_api_call` | Condensed output by default (`includeToolOutputs=false`), answers pending permissions (`once`/`always`/`reject`), inspects diffs, and interrupts stuck sessions. |
| **Automate Chrome tabs, fill forms, or scrape JS pages** | **`browse_execute`** (`browse_status`, `browse_tabs`) | `oc_webfetch` | Drives the user's real Chrome session via Playwright-style scripts (`snapshot()`, `ref()`, `fill()`, `click()`, `handoff()`). |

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
5. **Coordinator–Worker Parallel Delegation (`ocs_delegate`):**
   * Pair `ocs_worktree_create` with `ocs_delegate` (which auto-detaches after `15s` if still running, or use `wait: false`) when running multiple worker agents in parallel so each sub-session edits an isolated Git branch.
   * Poll progress with `ocs_session_wait` / `ocs_session_messages` (condensed by default), approve/reject prompts via `ocs_session_reply`, review changes with `ocs_session_diff`, stop runaway loops with `ocs_session_abort`, and clean up with `ocs_worktree_remove`.
6. **Browser Automation & Human Handoff (`browse_execute`):**
   * Always call `snapshot({ interactive: true })` and target elements via `ref("e12")` rather than brittle CSS selectors.
   * If a page requires login, 2FA, CAPTCHA, or payment confirmation, call `handoff(message)` so the user completes it in Chrome before resuming.
   * Close tabs created by the agent (`page.close()` or `browse_tabs(action="close")`) when done, but never close tabs lent by the user (`lent: true`).

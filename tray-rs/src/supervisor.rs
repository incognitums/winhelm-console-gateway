use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const DETACHED_PROCESS: u32 = 0x00000008;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BridgeConfig {
    pub name: Option<String>,
    pub listen_port: Option<u16>,
    pub tailscale_serve_port: Option<u16>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct OAuthConfig {
    pub enabled: Option<bool>,
    pub authority: Option<String>,
    pub client_id: Option<String>,
    pub client_ids: Option<Vec<String>>,
    pub store_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GatewayConfig {
    pub listen_port: Option<u16>,
    pub admin_port: Option<u16>,
    pub upstream_url: Option<String>,
    pub oauth: Option<OAuthConfig>,
    pub local_bridges: Option<Vec<BridgeConfig>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct StaticClientRecord {
    pub client_id: String,
    pub status: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct OAuthGrantRecord {
    pub status: Option<String>,
    pub access_token_expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct R7Store {
    pub static_o_auth_clients: Option<Vec<StaticClientRecord>>,
    pub oauth_grants: Option<Vec<OAuthGrantRecord>>,
}

#[derive(Debug, Clone, Default)]
pub struct ServiceSnapshot {
    pub core_up: bool,
    pub gateway_up: bool,
    pub admin_up: bool,
    pub bridges_up: bool,
    pub bridge_summary: String,
    pub active_grants: usize,
    pub clients: Vec<StaticClientRecord>,
    pub core_port: u16,
    pub gw_port: u16,
    pub admin_port: u16,
}

pub fn resolve_root() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("config.json").exists() || dir.join("server.js").exists() {
                return dir.to_path_buf();
            }
            if let Some(parent) = dir.parent() {
                if parent.join("config.json").exists() || parent.join("server.js").exists() {
                    return parent.to_path_buf();
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn load_gateway_config(root: &Path) -> GatewayConfig {
    let p = root.join("config.json");
    let raw = fs::read_to_string(p).unwrap_or_default();
    let clean = raw.trim_start_matches('\u{feff}');
    serde_json::from_str(clean).unwrap_or_default()
}

pub fn port_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(180)).is_ok()
}

fn parse_port_from_url(url: &str, fallback: u16) -> u16 {
    if let Some(rest) = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")) {
        let host_port = rest.split('/').next().unwrap_or("");
        if let Some((_, p)) = host_port.rsplit_once(':') {
            if let Ok(num) = p.parse::<u16>() {
                return num;
            }
        }
    }
    fallback
}

pub fn collect_snapshot(root: &Path) -> ServiceSnapshot {
    let cfg = load_gateway_config(root);
    let gw_port = cfg.listen_port.unwrap_or(18788);
    let admin_port = cfg.admin_port.unwrap_or(18789);
    let core_port = cfg
        .upstream_url
        .as_deref()
        .map(|u| parse_port_from_url(u, 18790))
        .unwrap_or(18790);

    let core_up = port_listening(core_port);
    let gateway_up = port_listening(gw_port);
    let admin_up = port_listening(admin_port);

    let bridges: Vec<BridgeConfig> = cfg
        .local_bridges
        .unwrap_or_default()
        .into_iter()
        .filter(|b| b.enabled.unwrap_or(true) && b.listen_port.unwrap_or(0) > 0)
        .collect();

    let mut bridges_up = false;
    let mut parts = Vec::new();
    for b in &bridges {
        let lp = b.listen_port.unwrap_or(0);
        let up = port_listening(lp);
        if up {
            bridges_up = true;
        }
        let name = b.name.clone().unwrap_or_else(|| lp.to_string());
        parts.push(format!("{}:{}", name, lp));
    }

    let mut active_grants = 0usize;
    let mut clients = Vec::new();
    if let Some(oauth) = cfg.oauth {
        if let Some(raw_store) = oauth.store_path {
            let store_path = if Path::new(&raw_store).is_absolute() {
                PathBuf::from(raw_store)
            } else {
                root.join(raw_store)
            };
            if let Ok(raw) = fs::read_to_string(store_path) {
                if let Ok(store) = serde_json::from_str::<R7Store>(&raw) {
                    active_grants = store
                        .oauth_grants
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|g| g.status.as_deref() == Some("active"))
                        .count();
                    clients = store
                        .static_o_auth_clients
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|c| c.status.as_deref() == Some("active"))
                        .collect();
                }
            }
        }
    }

    ServiceSnapshot {
        core_up,
        gateway_up,
        admin_up,
        bridges_up,
        bridge_summary: parts.join(", "),
        active_grants,
        clients,
        core_port,
        gw_port,
        admin_port,
    }
}

fn spawn_hidden_node(root: &Path, script: &Path, args: &[&str], stdout_log: &Path, stderr_log: &Path, pid_file: Option<&Path>) -> Result<u32, String> {
    let out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(stdout_log)
        .map_err(|e| format!("open stdout log: {}", e))?;
    let err = OpenOptions::new()
        .create(true)
        .append(true)
        .open(stderr_log)
        .map_err(|e| format!("open stderr log: {}", e))?;

    let mut cmd = Command::new("node");
    cmd.arg(script)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);

    let child = cmd.spawn().map_err(|e| format!("spawn node {}: {}", script.display(), e))?;
    let pid = child.id();
    if let Some(pf) = pid_file {
        let _ = fs::write(pf, pid.to_string());
    }
    Ok(pid)
}

fn run_ps_hidden(root: &Path, script: &Path, args: &[&str]) -> Result<(), String> {
    Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(script)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("spawn powershell {}: {}", script.display(), e))?;
    Ok(())
}

pub fn start_core(root: &Path) -> String {
    let snap = collect_snapshot(root);
    if snap.core_up {
        return format!("WinHelm Core already running (:{})", snap.core_port);
    }
    let local_entry = root.parent().map(|p| p.join("winhelm-mcp").join("dist").join("index.js"));
    if let Some(entry) = local_entry {
        if entry.exists() {
            let workdir = entry.parent().and_then(|p| p.parent()).unwrap_or(root);
            let port_str = snap.core_port.to_string();
            let res = spawn_hidden_node(
                workdir,
                &entry,
                &["--port", &port_str],
                &root.join("core.stdout.log"),
                &root.join("core.stderr.log"),
                Some(&root.join("core.pid")),
            );
            return match res {
                Ok(pid) => format!("Starting WinHelm Core (PID {})...", pid),
                Err(e) => format!("Start Core error: {}", e),
            };
        }
    }
    match run_ps_hidden(root, &root.join("start-core.ps1"), &[]) {
        Ok(()) => "Starting WinHelm Core...".to_string(),
        Err(e) => e,
    }
}

pub fn stop_core(root: &Path) -> String {
    match run_ps_hidden(root, &root.join("stop-core.ps1"), &[]) {
        Ok(()) => "Stopping WinHelm Core...".to_string(),
        Err(e) => e,
    }
}

pub fn start_gateway(root: &Path) -> String {
    let snap = collect_snapshot(root);
    if snap.gateway_up {
        return format!("Gateway already running (:{})", snap.gw_port);
    }
    match spawn_hidden_node(
        root,
        &root.join("server.js"),
        &[],
        &root.join("gateway.stdout.log"),
        &root.join("gateway.stdout.log.err"),
        Some(&root.join("gateway.pid")),
    ) {
        Ok(pid) => format!("Started Gateway (PID {})", pid),
        Err(e) => format!("Start Gateway error: {}", e),
    }
}

pub fn stop_gateway(root: &Path) -> String {
    let pid_path = root.join("gateway.pid");
    if let Ok(raw) = fs::read_to_string(&pid_path) {
        let pid_str = raw.trim();
        if !pid_str.is_empty() && pid_str.chars().all(|c| c.is_ascii_digit()) {
            let _ = Command::new("taskkill")
                .args(["/PID", pid_str, "/T", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = fs::remove_file(&pid_path);
            return format!("Gateway stopped (PID {})", pid_str);
        }
    }
    "Gateway not running".to_string()
}

pub fn start_bridges(root: &Path) -> String {
    let snap = collect_snapshot(root);
    if snap.bridge_summary.is_empty() {
        return String::new();
    }
    if snap.bridges_up {
        return "Bridges already running".to_string();
    }
    match spawn_hidden_node(
        root,
        &root.join("local-bridges.mjs"),
        &[],
        &root.join("bridges.stdout.log"),
        &root.join("bridges.stderr.log"),
        Some(&root.join("bridges.pid")),
    ) {
        Ok(pid) => format!("Started Local Bridges (PID {})", pid),
        Err(e) => format!("Start Bridges error: {}", e),
    }
}

pub fn stop_bridges(root: &Path) -> String {
    let pid_path = root.join("bridges.pid");
    if let Ok(raw) = fs::read_to_string(&pid_path) {
        let pid_str = raw.trim();
        if !pid_str.is_empty() && pid_str.chars().all(|c| c.is_ascii_digit()) {
            let _ = Command::new("taskkill")
                .args(["/PID", pid_str, "/T", "/F"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = fs::remove_file(&pid_path);
            return format!("Bridges stopped (PID {})", pid_str);
        }
    }
    "Bridges not running".to_string()
}

pub fn start_all(root: &Path) -> String {
    let a = start_core(root);
    let b = start_gateway(root);
    let c = start_bridges(root);
    [a, b, c].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" | ")
}

pub fn stop_all(root: &Path) -> String {
    let a = stop_bridges(root);
    let b = stop_gateway(root);
    let c = stop_core(root);
    [a, b, c].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" | ")
}

pub fn open_console(root: &Path) -> String {
    match run_ps_hidden(root, &root.join("tray").join("open-console.ps1"), &[]) {
        Ok(()) => "Opening WinHelm Control Console...".to_string(),
        Err(e) => e,
    }
}

pub fn watchdog_heal(root: &Path, desired_running: bool, last_heal: &mut Instant) {
    if !desired_running {
        return;
    }
    if last_heal.elapsed() < Duration::from_secs(12) {
        return;
    }
    let snap = collect_snapshot(root);
    let mut healed = false;
    if !snap.core_up {
        let _ = start_core(root);
        healed = true;
    }
    if !snap.gateway_up {
        let _ = start_gateway(root);
        healed = true;
    }
    if !snap.bridge_summary.is_empty() && !snap.bridges_up {
        let _ = start_bridges(root);
        healed = true;
    }
    if healed {
        *last_heal = Instant::now();
    }
}

pub fn autostart_enabled() -> bool {
    if let Ok(hkcu) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run")
    {
        return hkcu.get_value::<String, _>("WinHelmTray").is_ok();
    }
    false
}

pub fn toggle_autostart() -> String {
    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let Ok((key, _)) = hkcu.create_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run") else {
        return "Failed to open Registry Run key".to_string();
    };
    if key.get_value::<String, _>("WinHelmTray").is_ok() {
        let _ = key.delete_value("WinHelmTray");
        return "Auto-Start on Windows Login: OFF".to_string();
    }
    if let Ok(exe) = std::env::current_exe() {
        let val = format!("\"{}\" --autostart-services", exe.display());
        if key.set_value("WinHelmTray", &val).is_ok() {
            return "Auto-Start on Windows Login: ON".to_string();
        }
    }
    "Failed to register Auto-Start".to_string()
}


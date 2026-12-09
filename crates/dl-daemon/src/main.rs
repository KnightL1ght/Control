mod api;
mod runtime;

use dl_core::{
    parse_website_entry, AppTarget, BlockMode, EnforcerBackend, KeywordTarget, MockEnforcer,
    StateCommand, WebsiteEntry,
};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{error, info};
#[cfg(feature = "dev-bypass")]
use tracing::warn;

const DEFAULT_PORT: u16 = 47821;

fn main() {
    #[cfg(windows)]
    dl_win::security::harden_process_dll_search();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    #[cfg(feature = "dev-bypass")]
    warn!("[DEV-BYPASS ENABLED - NOT FOR PRODUCTION]");

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        let code = cmd_launch_ui(&[]);
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }
    let cmd = args[0].as_str();

    let exit_code = match cmd {
        "launch" => cmd_launch_ui(&args[1..]),
        "install" => cmd_install(),
        "uninstall" => cmd_uninstall(&args[1..]),
        "service" => cmd_service(&args[1..]),
        "guardian" => cmd_guardian(&args[1..]),
        "run" => cmd_run(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "lock" => cmd_lock(&args[1..]),
        #[cfg(feature = "dev-bypass")]
        "dev-unlock" => cmd_dev_unlock(&args[1..]),
        "help" | "--help" | "-h" => {
            print_help();
            0
        }
        other => {
            eprintln!("Unknown command: {}", other);
            print_help();
            2
        }
    };

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn print_help() {
    println!(
        "Control v{} — Free, tamper-resistant lockout daemon\n\n\
         USAGE:\n  \
           control                       (double-click: start & open UI)\n  \
           control install\n  \
           control uninstall\n  \
           control run [--port 47821] [--data-dir <path>]\n  \
           control status [--data-dir <path>]\n  \
           control lock --minutes <N> [--apps a.exe,b.exe] [--domains youtube.com,shorts] [--keywords kw1,kw2] [--hardcore] [--data-dir <path>]\n  \
           control service <primary|watchdog>",
        env!("CARGO_PKG_VERSION")
    );
    #[cfg(feature = "dev-bypass")]
    println!(
        "  control run --dry-run [--port 47821] [--data-dir <path>]\n  \
         control dev-unlock [--data-dir <path>]"
    );
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        dl_win::installer::default_data_dir()
    }
    #[cfg(target_os = "linux")]
    {
        dl_linux::installer::default_data_dir()
    }
    #[cfg(target_os = "macos")]
    {
        dl_macos::installer::default_data_dir()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        PathBuf::from("./dl-data")
    }
}

fn platform_enforcer(data_dir: PathBuf) -> Box<dyn EnforcerBackend> {
    #[cfg(windows)]
    {
        Box::new(dl_win::backend::WindowsEnforcer::new(data_dir))
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(dl_linux::backend::LinuxEnforcer::new(data_dir))
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(dl_macos::backend::MacOsEnforcer::new(data_dir))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = data_dir;
        Box::new(MockEnforcer::new())
    }
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn cmd_install() -> i32 {
    #[cfg(windows)]
    {
        match dl_win::installer::install_services() {
            Ok(()) => {
                println!(
                    "Installed ControlSvc + ControlGuard. UI: http://127.0.0.1:{}",
                    DEFAULT_PORT
                );
                0
            }
            Err(e) => {
                eprintln!("Install failed: {}", e);
                1
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        match dl_linux::installer::install_services() {
            Ok(()) => {
                println!(
                    "Installed control.service + control-guard.service. UI: http://127.0.0.1:{}",
                    DEFAULT_PORT
                );
                0
            }
            Err(e) => {
                eprintln!("Install failed: {}", e);
                1
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        match dl_macos::installer::install_services() {
            Ok(()) => {
                println!(
                    "Installed com.control.daemon + com.control.guard LaunchDaemons. UI: http://127.0.0.1:{}",
                    DEFAULT_PORT
                );
                0
            }
            Err(e) => {
                eprintln!("Install failed: {}", e);
                1
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        eprintln!("Service installer is not supported on this OS.");
        1
    }
}

fn cmd_uninstall(args: &[String]) -> i32 {
    let data_dir = parse_flag_value(args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);
    #[cfg(feature = "dev-bypass")]
    let force_dev = has_flag(args, "--force-dev");
    #[cfg(not(feature = "dev-bypass"))]
    let force_dev = false;

    #[cfg(windows)]
    {
        match dl_win::installer::uninstall_services(&data_dir, force_dev) {
            Ok(()) => {
                println!("Uninstalled Control cleanly.");
                0
            }
            Err(e) => {
                eprintln!("Uninstall denied/failed: {}", e);
                1
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        match dl_linux::installer::uninstall_services(&data_dir, force_dev) {
            Ok(()) => {
                println!("Uninstalled Control cleanly.");
                0
            }
            Err(e) => {
                eprintln!("Uninstall denied/failed: {}", e);
                1
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        match dl_macos::installer::uninstall_services(&data_dir, force_dev) {
            Ok(()) => {
                println!("Uninstalled Control cleanly.");
                0
            }
            Err(e) => {
                eprintln!("Uninstall denied/failed: {}", e);
                1
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (data_dir, force_dev);
        eprintln!("Service uninstaller is not supported on this OS.");
        1
    }
}

fn cmd_service(args: &[String]) -> i32 {
    #[cfg(windows)]
    {
        let role = args.first().map(|s| s.as_str()).unwrap_or("primary");
        let is_locked = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(AtomicBool::new(false));

        match role {
            "primary" => {
                let res = dl_win::service::run_windows_service(
                    dl_win::watchdog::PRIMARY_SERVICE_NAME,
                    is_locked,
                    shutdown,
                    |locked_flag, stop_flag| {
                        let data_dir = dl_win::installer::default_data_dir();
                        let backend: Box<dyn EnforcerBackend> =
                            Box::new(dl_win::backend::WindowsEnforcer::new(data_dir.clone()));
                        if let Ok(rt) = runtime::DaemonRuntime::new(&data_dir, backend, locked_flag)
                        {
                            let shared = Arc::new(Mutex::new(rt));
                            let loop_handle = runtime::spawn_enforcement_loop(
                                Arc::clone(&shared),
                                Arc::clone(&stop_flag),
                                false,
                                None,
                            );
                            let _ = api::serve_http(DEFAULT_PORT, shared, stop_flag);
                            let _ = loop_handle.join();
                        }
                    },
                );
                if let Err(e) = res {
                    error!("Primary service error: {}", e);
                    return 1;
                }
                0
            }
            "watchdog" => {
                let res = dl_win::service::run_windows_service(
                    dl_win::watchdog::WATCHDOG_SERVICE_NAME,
                    is_locked,
                    shutdown,
                    |locked_flag, stop_flag| {
                        let data_dir = dl_win::installer::default_data_dir();
                        let bin = dl_win::installer::installed_binary_path();
                        let mut prev_locked: Option<bool> = None;
                        while !stop_flag.load(Ordering::SeqCst) {
                            let locked = is_state_locked_on_disk(&data_dir);
                            locked_flag.store(locked, Ordering::SeqCst);
                            if prev_locked != Some(locked) {
                                let _ = dl_win::security::apply_process_dacl(locked);
                                prev_locked = Some(locked);
                            }
                            let _ = dl_win::watchdog::ensure_peer_alive(
                                dl_win::watchdog::PRIMARY_SERVICE_NAME,
                                "Control Lockout Service",
                                &bin,
                                "primary",
                                locked,
                            );
                            std::thread::sleep(Duration::from_millis(1500));
                        }
                    },
                );
                if let Err(e) = res {
                    error!("Watchdog service error: {}", e);
                    return 1;
                }
                0
            }
            _ => {
                eprintln!("Unknown service role: {}", role);
                2
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let role = args.first().map(|s| s.as_str()).unwrap_or("primary");
        let data_dir = default_data_dir();
        match role {
            "primary" => {
                let is_locked = Arc::new(AtomicBool::new(false));
                let shutdown = Arc::new(AtomicBool::new(false));
                let backend = platform_enforcer(data_dir.clone());
                let rt = match runtime::DaemonRuntime::new(&data_dir, backend, is_locked) {
                    Ok(rt) => Arc::new(Mutex::new(rt)),
                    Err(e) => {
                        error!("Primary daemon init failed: {}", e);
                        return 1;
                    }
                };
                let loop_handle = runtime::spawn_enforcement_loop(
                    Arc::clone(&rt),
                    Arc::clone(&shutdown),
                    false,
                    None,
                );
                if let Err(e) = api::serve_http(DEFAULT_PORT, rt, Arc::clone(&shutdown)) {
                    error!("HTTP server error: {}", e);
                    shutdown.store(true, Ordering::SeqCst);
                    let _ = loop_handle.join();
                    return 1;
                }
                let _ = loop_handle.join();
                0
            }
            "watchdog" => {
                loop {
                    let locked = is_state_locked_on_disk(&data_dir);
                    if locked {
                        #[cfg(target_os = "linux")]
                        {
                            let active = std::process::Command::new("/usr/bin/systemctl")
                                .args(["is-active", "--quiet", "control.service"])
                                .status()
                                .map(|s| s.success())
                                .unwrap_or(false);
                            if !active {
                                let _ = std::process::Command::new("/usr/bin/systemctl")
                                    .args(["start", "control.service"])
                                    .status();
                            }
                        }
                        #[cfg(target_os = "macos")]
                        {
                            let running = std::process::Command::new("/bin/launchctl")
                                .args(["print", "system/com.control.daemon"])
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .status()
                                .map(|s| s.success())
                                .unwrap_or(false);
                            if !running {
                                let _ = std::process::Command::new("/bin/launchctl")
                                    .args([
                                        "bootstrap",
                                        "system",
                                        "/Library/LaunchDaemons/com.control.daemon.plist",
                                    ])
                                    .status();
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(1500));
                }
            }
            _ => {
                eprintln!("Unknown service role: {}", role);
                2
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = args;
        eprintln!("Service mode not supported on this OS.");
        1
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn is_state_locked_on_disk(data_dir: &std::path::Path) -> bool {
    use chrono::{Local, Utc};
    let salt = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "local-host".into());
    if let Ok(store) = dl_core::StateStore::new(data_dir, &salt) {
        let now_utc = Utc::now().timestamp();
        if let Ok((state, _)) = store.load(now_utc) {
            let ctx = dl_core::LocalTimeContext::from_naive(Local::now().naive_local());
            return dl_core::evaluate(&state, now_utc, &ctx).is_locked;
        }
    }
    false
}

fn cmd_run(args: &[String]) -> i32 {
    let port: u16 = parse_flag_value(args, "--port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let data_dir = parse_flag_value(args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);

    #[cfg(feature = "dev-bypass")]
    let dry_run = has_flag(args, "--dry-run");
    #[cfg(not(feature = "dev-bypass"))]
    let dry_run = {
        if has_flag(args, "--dry-run") {
            eprintln!("--dry-run is disabled in production builds.");
            return 2;
        }
        false
    };

    let backend: Box<dyn EnforcerBackend> = if dry_run {
        info!("Starting in --dry-run mode (MockEnforcer)");
        Box::new(MockEnforcer::new())
    } else {
        platform_enforcer(data_dir.clone())
    };

    let is_locked = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));

    #[cfg(windows)]
    if !dry_run {
        dl_win::security::install_console_ctrl_guard(Arc::clone(&is_locked));
    }

    let rt = match runtime::DaemonRuntime::new(&data_dir, backend, is_locked) {
        Ok(rt) => Arc::new(Mutex::new(rt)),
        Err(e) => {
            eprintln!("Failed initializing runtime: {}", e);
            return 1;
        }
    };

    let guardian_cfg = if dry_run {
        None
    } else {
        Some((port, data_dir.clone()))
    };
    let loop_handle = runtime::spawn_enforcement_loop(
        Arc::clone(&rt),
        Arc::clone(&shutdown),
        dry_run,
        guardian_cfg,
    );

    if let Err(e) = api::serve_http(port, rt, Arc::clone(&shutdown)) {
        eprintln!("HTTP server error: {}", e);
        shutdown.store(true, Ordering::SeqCst);
        let _ = loop_handle.join();
        return 1;
    }

    let _ = loop_handle.join();
    0
}

fn open_url_in_browser(url: &str) {
    if !url.starts_with("http://127.0.0.1:") {
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let rundll = PathBuf::from(windir).join("System32").join("rundll32.exe");
        let _ = std::process::Command::new(rundll)
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("/usr/bin/xdg-open")
            .arg(url)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/open")
            .arg(url)
            .spawn();
    }
}

fn resolve_writable_data_dir() -> PathBuf {
    let preferred = default_data_dir();
    if std::fs::create_dir_all(&preferred).is_ok() {
        let probe = preferred.join(".dl_write_probe");
        if std::fs::write(&probe, b"ok").is_ok() {
            let _ = std::fs::remove_file(&probe);
            return preferred;
        }
    }
    let fallback = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("XDG_DATA_HOME"))
        .or_else(|_| std::env::var("HOME").map(|h| format!("{}/.local/share", h)))
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("Control");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// Zero-friction double-click launcher:
/// - If already running on `127.0.0.1:47821`, opens browser immediately and exits.
/// - Otherwise starts standalone daemon on `127.0.0.1:47821` and auto-opens browser.
fn cmd_launch_ui(args: &[String]) -> i32 {
    let url = format!("http://127.0.0.1:{}", DEFAULT_PORT);
    let addr = SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT));
    if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
        println!("Control already running — opening {}", url);
        open_url_in_browser(&url);
        return 0;
    }

    let data_dir = parse_flag_value(args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(resolve_writable_data_dir);
    println!("============================================================");
    println!("  Control v{}", env!("CARGO_PKG_VERSION"));
    println!("  Dashboard: {}  (opening in browser...)", url);
    println!("  Data dir:  {}", data_dir.display());
    println!("  Tip: Run scripts\\install.ps1 as Admin for full SYSTEM + WFP.");
    println!("  Keep this window open while using standalone mode.");
    println!("============================================================");

    let url_clone = url.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(350));
        open_url_in_browser(&url_clone);
    });

    let backend = platform_enforcer(data_dir.clone());

    let is_locked = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));

    #[cfg(windows)]
    dl_win::security::install_console_ctrl_guard(Arc::clone(&is_locked));

    let rt = match runtime::DaemonRuntime::new(&data_dir, backend, is_locked) {
        Ok(rt) => Arc::new(Mutex::new(rt)),
        Err(e) => {
            eprintln!("Failed initializing runtime: {}", e);
            return 1;
        }
    };

    let loop_handle = runtime::spawn_enforcement_loop(
        Arc::clone(&rt),
        Arc::clone(&shutdown),
        false,
        Some((DEFAULT_PORT, data_dir.clone())),
    );

    if let Err(e) = api::serve_http(DEFAULT_PORT, rt, Arc::clone(&shutdown)) {
        eprintln!("HTTP server error: {}", e);
        shutdown.store(true, Ordering::SeqCst);
        let _ = loop_handle.join();
        return 1;
    }

    let _ = loop_handle.join();
    0
}

fn cmd_guardian(args: &[String]) -> i32 {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        let mut parent_pid: u32 = parse_flag_value(args, "--parent-pid")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let port: u16 = parse_flag_value(args, "--port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_PORT);
        let data_dir = parse_flag_value(args, "--data-dir")
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);

        let _ = dl_win::security::apply_process_dacl(true);

        loop {
            std::thread::sleep(Duration::from_millis(350));
            if !is_state_locked_on_disk(&data_dir) {
                let _ = dl_win::security::apply_process_dacl(false);
                return 0;
            }
            if !dl_win::security::is_pid_alive(parent_pid) {
                if !is_state_locked_on_disk(&data_dir) {
                    let _ = dl_win::security::apply_process_dacl(false);
                    return 0;
                }
                if let Ok(exe) = std::env::current_exe() {
                    if let Ok(child) = std::process::Command::new(exe)
                        .args([
                            "run",
                            "--port",
                            &port.to_string(),
                            "--data-dir",
                            &data_dir.to_string_lossy(),
                        ])
                        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
                        .spawn()
                    {
                        parent_pid = child.id();
                        std::thread::sleep(Duration::from_millis(1000));
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = args;
        0
    }
}

fn cmd_status(args: &[String]) -> i32 {
    let data_dir = parse_flag_value(args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);
    let is_locked = Arc::new(AtomicBool::new(false));
    match runtime::DaemonRuntime::new(&data_dir, Box::new(MockEnforcer::new()), is_locked) {
        Ok(rt) => {
            println!(
                "Status: {} | Active locks: {} | Blocked apps: {} | Blocked domains: {} | Blocked keywords: {} | Clock tampered: {}",
                if rt.snapshot.is_locked { "LOCKED" } else { "UNLOCKED" },
                rt.snapshot.active_lock_names.len(),
                rt.snapshot.blocked_apps.len(),
                rt.snapshot.blocked_domains.len(),
                rt.snapshot.blocked_keywords.len(),
                rt.snapshot.clock_tampered
            );
            0
        }
        Err(e) => {
            eprintln!("Status error: {}", e);
            1
        }
    }
}

fn cmd_lock(args: &[String]) -> i32 {
    if has_flag(args, "--indefinite") {
        eprintln!(
            "New locks must start on a timer first (--minutes <N>) to verify rules safely; promote the active lock to ∞ Indefinite in the UI."
        );
        return 2;
    }
    let minutes: u64 = match parse_flag_value(args, "--minutes").and_then(|v| v.parse().ok()) {
        Some(m) if m >= 1 => m,
        _ => {
            eprintln!("--minutes <N> (>= 1) is required");
            return 2;
        }
    };
    let apps: Vec<AppTarget> = parse_flag_value(args, "--apps")
        .unwrap_or_default()
        .split(',')
        .filter_map(AppTarget::new)
        .collect();
    let mut domains = Vec::new();
    let mut keywords = Vec::new();
    for raw in parse_flag_value(args, "--domains")
        .unwrap_or_default()
        .split(',')
    {
        match parse_website_entry(raw) {
            Some(WebsiteEntry::Domain(d)) => domains.push(d),
            Some(WebsiteEntry::Keyword(k)) => keywords.push(k),
            None => {}
        }
    }
    for raw in parse_flag_value(args, "--keywords")
        .unwrap_or_default()
        .split(',')
    {
        if let Some(k) = KeywordTarget::new(raw) {
            keywords.push(k);
        }
    }
    let hardcore = has_flag(args, "--hardcore");
    let data_dir = parse_flag_value(args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);

    let is_locked = Arc::new(AtomicBool::new(false));
    let mut rt = match runtime::DaemonRuntime::new(&data_dir, Box::new(MockEnforcer::new()), is_locked) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed opening state: {}", e);
            return 1;
        }
    };

    match rt.mutate(StateCommand::StartInstantLock {
        name: format!("CLI Lock ({}m)", minutes),
        duration_secs: minutes.saturating_mul(60),
        indefinite: false,
        apps,
        app_mode: BlockMode::Blocklist,
        domains,
        keywords,
        hardcore,
        lock_config: true,
    }) {
        Ok(()) => {
            println!("Instant lock started for {} minutes.", minutes);
            0
        }
        Err(e) => {
            eprintln!("Lock failed: {}", e);
            1
        }
    }
}

#[cfg(feature = "dev-bypass")]
fn cmd_dev_unlock(args: &[String]) -> i32 {
    let data_dir = parse_flag_value(args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);
    let backend = platform_enforcer(data_dir.clone());
    let is_locked = Arc::new(AtomicBool::new(false));
    match runtime::DaemonRuntime::new(&data_dir, backend, is_locked) {
        Ok(mut rt) => {
            rt.dev_force_unlock();
            println!(
                "[DEV-BYPASS] Unlocked all lockouts and cleared OS rules in {}",
                data_dir.display()
            );
            0
        }
        Err(e) => {
            eprintln!("dev-unlock failed: {}", e);
            1
        }
    }
}

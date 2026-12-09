use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::System::Threading::{
    AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, SetFocus, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, VK_CONTROL,
    VK_LSHIFT, VK_MENU, VK_RSHIFT, VK_SHIFT, VK_W,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GetClassNameW, GetForegroundWindow, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, SetForegroundWindow, ShowWindow,
    SW_MINIMIZE, SW_RESTORE,
};

use crate::process::list_running_processes;
use crate::protected::{
    is_known_browser_class, is_known_browser_exe, window_title_matches_target_with_exceptions,
};
use crate::uia_tabs;

/// Minimum cooldown per browser window HWND between `Ctrl+W` tab closures so a slow-closing
/// tab never causes a second `Ctrl+W` to close an adjacent benign tab.
const TAB_CLOSE_COOLDOWN_MS: u64 = 700;

static TAB_CLOSE_COOLDOWN: OnceLock<Mutex<HashMap<isize, Instant>>> = OnceLock::new();

fn can_close_tab_now(hwnd: HWND) -> bool {
    let map_lock = TAB_CLOSE_COOLDOWN.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut map) = map_lock.lock() else {
        return false;
    };
    let now = Instant::now();
    map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));
    let key = hwnd as isize;
    if let Some(prev) = map.get(&key) {
        if now.duration_since(*prev) < Duration::from_millis(TAB_CLOSE_COOLDOWN_MS) {
            return false;
        }
    }
    map.insert(key, now);
    true
}

fn key_input(vk: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

/// Surgically close ONLY the active tab in the given browser window by sending `Ctrl+W`
/// (NEVER `WM_CLOSE`, which would kill the entire browser session).
///
/// Safety guarantees:
/// 1. Enforces 700ms per-HWND cooldown to avoid double-closing adjacent tabs.
/// 2. Restores minimized browser windows (`SW_RESTORE`) so existing tabs in minimized windows
///    cannot evade blocking, and re-minimizes afterwards if the window still exists.
/// 3. Attaches to BOTH the current foreground thread (`fg_tid`) and target thread (`target_tid`)
///    so `SetForegroundWindow` succeeds even when the browser window is unfocused.
/// 4. Releases Shift/Alt modifiers before sending `Ctrl+W` so it can NEVER become `Ctrl+Shift+W`.
/// 5. Verifies `GetForegroundWindow() == hwnd` right before `SendInput` so keystrokes never hit another app.
unsafe fn close_active_browser_tab(hwnd: HWND) -> bool {
    if !can_close_tab_now(hwnd) {
        return false;
    }

    let was_iconic = IsIconic(hwnd) != 0;
    if was_iconic {
        let _ = ShowWindow(hwnd, SW_RESTORE);
        std::thread::sleep(Duration::from_millis(40));
    }

    let prev_fg = GetForegroundWindow();
    let cur_tid = GetCurrentThreadId();
    let fg_tid = if !prev_fg.is_null() {
        GetWindowThreadProcessId(prev_fg, std::ptr::null_mut())
    } else {
        0
    };
    let target_tid = GetWindowThreadProcessId(hwnd, std::ptr::null_mut());

    let mut attached_fg = false;
    let mut attached_target = false;

    if prev_fg != hwnd {
        if fg_tid != 0 && fg_tid != cur_tid {
            attached_fg = AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        }
        if target_tid != 0 && target_tid != cur_tid && target_tid != fg_tid {
            attached_target = AttachThreadInput(cur_tid, target_tid, 1) != 0;
        }
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(hwnd);
        std::thread::sleep(Duration::from_millis(40));
    }

    let is_focused = GetForegroundWindow() == hwnd;
    let sent = if is_focused {
        let inputs = [
            // Explicitly release Shift/Alt so Ctrl+W can never turn into Ctrl+Shift+W (close window)
            key_input(VK_SHIFT, KEYEVENTF_KEYUP),
            key_input(VK_LSHIFT, KEYEVENTF_KEYUP),
            key_input(VK_RSHIFT, KEYEVENTF_KEYUP),
            key_input(VK_MENU, KEYEVENTF_KEYUP),
            // Press & release Ctrl+W (close active tab only)
            key_input(VK_CONTROL, 0),
            key_input(VK_W, 0),
            key_input(VK_W, KEYEVENTF_KEYUP),
            key_input(VK_CONTROL, KEYEVENTF_KEYUP),
        ];
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    } else {
        0
    };

    if attached_target {
        let _ = AttachThreadInput(cur_tid, target_tid, 0);
    }
    if attached_fg {
        let _ = AttachThreadInput(cur_tid, fg_tid, 0);
    }

    if sent > 0 {
        std::thread::sleep(Duration::from_millis(25));
        if was_iconic {
            if IsWindow(hwnd) != 0 {
                let _ = ShowWindow(hwnd, SW_MINIMIZE);
            }
        } else if !prev_fg.is_null() && prev_fg != hwnd && IsWindow(prev_fg) != 0 {
            let _ = SetForegroundWindow(prev_fg);
        }
    }

    sent > 0
}

struct EnumContext<'a> {
    self_pid: u32,
    pid_to_exe: &'a HashMap<u32, String>,
    blocked_domains: &'a BTreeSet<String>,
    blocked_keywords: &'a BTreeSet<String>,
    keyword_exceptions: &'a BTreeSet<String>,
    hits: Vec<String>,
}

/// Inspect visible top-level browser windows and close ONLY the active tab (`Ctrl+W`)
/// when its title matches a blocked keyword (respecting unbypassable keyword exceptions)
/// or exact blocked domain string.
pub fn enforce_browser_window_targets(
    blocked_domains: &BTreeSet<String>,
    blocked_keywords: &BTreeSet<String>,
    keyword_exceptions: &BTreeSet<String>,
) -> Vec<String> {
    if blocked_keywords.is_empty() && blocked_domains.is_empty() {
        return Vec::new();
    }

    let self_pid = unsafe { GetCurrentProcessId() };
    let pid_to_exe: HashMap<u32, String> = list_running_processes().into_iter().collect();
    let mut ctx = EnumContext {
        self_pid,
        pid_to_exe: &pid_to_exe,
        blocked_domains,
        blocked_keywords,
        keyword_exceptions,
        hits: Vec::new(),
    };

    unsafe {
        let _ = EnumWindows(Some(enum_window_proc), &mut ctx as *mut EnumContext as LPARAM);
    }

    ctx.hits
}

/// Backwards-compatible wrapper for keyword-only checks.
pub fn enforce_browser_window_keywords(blocked_keywords: &BTreeSet<String>) -> Vec<String> {
    enforce_browser_window_targets(&BTreeSet::new(), blocked_keywords, &BTreeSet::new())
}

unsafe extern "system" fn enum_window_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }

    let ctx = &mut *(lparam as *mut EnumContext);
    let mut pid: u32 = 0;
    let _ = GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == 0 || pid == ctx.self_pid {
        return 1;
    }
    let exe = ctx
        .pid_to_exe
        .get(&pid)
        .map(|s| s.as_str())
        .unwrap_or("unknown");
    if exe == "control.exe" || exe == "dopamine-level.exe" {
        return 1;
    }

    let mut class_buf = [0u16; 128];
    let class_len = GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
    let class_name = if class_len > 0 {
        String::from_utf16_lossy(&class_buf[..class_len as usize])
    } else {
        String::new()
    };

    if !is_known_browser_exe(exe) && !is_known_browser_class(&class_name) {
        return 1;
    }

    // 1. Primary path: UI Automation inspects ALL tabs (active + background) and the address bar
    //    URL, closing matching tabs silently via their UIA Close button without stealing focus.
    let uia_res = uia_tabs::close_matching_tabs_in_window(
        hwnd,
        ctx.blocked_domains,
        ctx.blocked_keywords,
        ctx.keyword_exceptions,
    );
    for m in &uia_res.closed_matches {
        ctx.hits
            .push(format!("{} tab closed via UIA (matched '{}')", exe, m));
    }
    if let Some(m) = uia_res.needs_ctrl_w_match {
        if close_active_browser_tab(hwnd) {
            ctx.hits
                .push(format!("{} tab closed via Ctrl+W (matched '{}')", exe, m));
        }
        return 1;
    }

    // 2. Fallback path: check top-level window title (covers browsers without UIA tab strips or
    //    minimized windows whose UIA tree was suspended by the browser).
    if !uia_res.saw_any_tab || uia_res.closed_matches.is_empty() {
        let mut buf = [0u16; 512];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            if let Some(matched) = window_title_matches_target_with_exceptions(
                &title,
                ctx.blocked_domains,
                ctx.blocked_keywords,
                ctx.keyword_exceptions,
            ) {
                if close_active_browser_tab(hwnd) {
                    ctx.hits.push(format!(
                        "{} tab closed via Ctrl+W (matched '{}')",
                        exe, matched
                    ));
                }
            }
        }
    }

    1
}

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::time::Duration;
use windows_sys::core::{BSTR, GUID, HRESULT};
use windows_sys::Win32::Foundation::{SysFreeString, SysStringLen, HWND};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};

use crate::protected::{
    url_matches_target_with_exceptions, window_title_matches_target_with_exceptions,
};

const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106u32 as i32;

const UIA_BUTTON_CONTROL_TYPE: i32 = 50000;
const UIA_EDIT_CONTROL_TYPE: i32 = 50004;
const UIA_TAB_ITEM_CONTROL_TYPE: i32 = 50019;
const UIA_DOCUMENT_CONTROL_TYPE: i32 = 50030;

const UIA_INVOKE_PATTERN_ID: i32 = 10000;
const UIA_VALUE_PATTERN_ID: i32 = 10002;
const UIA_SELECTION_ITEM_PATTERN_ID: i32 = 10010;

const CLSID_CUI_AUTOMATION: GUID = GUID {
    data1: 0xff48_dba4,
    data2: 0x60ef,
    data3: 0x4201,
    data4: [0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e],
};
const IID_IUI_AUTOMATION: GUID = GUID {
    data1: 0x30cb_e57d,
    data2: 0xd9d0,
    data3: 0x452a,
    data4: [0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee],
};
const IID_IUI_AUTOMATION_INVOKE_PATTERN: GUID = GUID {
    data1: 0xfb37_7fbe,
    data2: 0x8ea6,
    data3: 0x46d5,
    data4: [0x9c, 0x73, 0x64, 0x99, 0x64, 0x2d, 0x30, 0x59],
};
const IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN: GUID = GUID {
    data1: 0xa8ef_a66a,
    data2: 0x0fda,
    data3: 0x421a,
    data4: [0x91, 0x94, 0x38, 0x02, 0x1f, 0x35, 0x78, 0xea],
};
const IID_IUI_AUTOMATION_VALUE_PATTERN: GUID = GUID {
    data1: 0xa94c_d8b1,
    data2: 0x0844,
    data3: 0x4cd6,
    data4: [0x9d, 0x2d, 0x64, 0x05, 0x37, 0xab, 0x39, 0xe9],
};

#[repr(C)]
struct IUnknownVtbl {
    _query_interface: usize,
    _add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IUIAutomationVtbl {
    iunknown: IUnknownVtbl,
    _pad1: [usize; 3],
    element_from_handle: unsafe extern "system" fn(
        *mut IUIAutomation,
        HWND,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT,
    _pad2: [usize; 7],
    get_control_view_walker: unsafe extern "system" fn(
        *mut IUIAutomation,
        *mut *mut IUIAutomationTreeWalker,
    ) -> HRESULT,
}

#[repr(C)]
struct IUIAutomation {
    lp_vtbl: *const IUIAutomationVtbl,
}

#[repr(C)]
struct IUIAutomationTreeWalkerVtbl {
    iunknown: IUnknownVtbl,
    _get_parent: usize,
    get_first_child_element: unsafe extern "system" fn(
        *mut IUIAutomationTreeWalker,
        *mut IUIAutomationElement,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT,
    _get_last_child: usize,
    get_next_sibling_element: unsafe extern "system" fn(
        *mut IUIAutomationTreeWalker,
        *mut IUIAutomationElement,
        *mut *mut IUIAutomationElement,
    ) -> HRESULT,
}

#[repr(C)]
struct IUIAutomationTreeWalker {
    lp_vtbl: *const IUIAutomationTreeWalkerVtbl,
}

#[repr(C)]
struct IUIAutomationElementVtbl {
    iunknown: IUnknownVtbl,
    _pad1: [usize; 11],
    get_current_pattern_as: unsafe extern "system" fn(
        *mut IUIAutomationElement,
        i32,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT,
    _pad2: [usize; 6],
    get_current_control_type:
        unsafe extern "system" fn(*mut IUIAutomationElement, *mut i32) -> HRESULT,
    _get_localized_control_type: usize,
    get_current_name: unsafe extern "system" fn(*mut IUIAutomationElement, *mut BSTR) -> HRESULT,
}

#[repr(C)]
struct IUIAutomationElement {
    lp_vtbl: *const IUIAutomationElementVtbl,
}

#[repr(C)]
struct IUIAutomationInvokePatternVtbl {
    iunknown: IUnknownVtbl,
    invoke: unsafe extern "system" fn(*mut IUIAutomationInvokePattern) -> HRESULT,
}

#[repr(C)]
struct IUIAutomationInvokePattern {
    lp_vtbl: *const IUIAutomationInvokePatternVtbl,
}

#[repr(C)]
struct IUIAutomationSelectionItemPatternVtbl {
    iunknown: IUnknownVtbl,
    select: unsafe extern "system" fn(*mut IUIAutomationSelectionItemPattern) -> HRESULT,
    _pad: [usize; 2],
    get_current_is_selected:
        unsafe extern "system" fn(*mut IUIAutomationSelectionItemPattern, *mut i32) -> HRESULT,
}

#[repr(C)]
struct IUIAutomationSelectionItemPattern {
    lp_vtbl: *const IUIAutomationSelectionItemPatternVtbl,
}

#[repr(C)]
struct IUIAutomationValuePatternVtbl {
    iunknown: IUnknownVtbl,
    _set_value: usize,
    get_current_value:
        unsafe extern "system" fn(*mut IUIAutomationValuePattern, *mut BSTR) -> HRESULT,
}

#[repr(C)]
struct IUIAutomationValuePattern {
    lp_vtbl: *const IUIAutomationValuePatternVtbl,
}

struct ComPtr<T> {
    ptr: *mut T,
}

impl<T> ComPtr<T> {
    unsafe fn from_raw(ptr: *mut T) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    fn as_ptr(&self) -> *mut T {
        self.ptr
    }
}

impl<T> Drop for ComPtr<T> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let vtbl = *(self.ptr as *const *const IUnknownVtbl);
                ((*vtbl).release)(self.ptr as *mut c_void);
            }
        }
    }
}

unsafe fn bstr_to_string_and_free(bstr: BSTR) -> String {
    if bstr.is_null() {
        return String::new();
    }
    let len = SysStringLen(bstr) as usize;
    let slice = std::slice::from_raw_parts(bstr, len);
    let s = String::from_utf16_lossy(slice);
    SysFreeString(bstr);
    s
}

unsafe fn get_control_type(el: &ComPtr<IUIAutomationElement>) -> i32 {
    let mut ct: i32 = 0;
    let vtbl = (*el.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_current_control_type)(el.as_ptr(), &mut ct);
    if hr >= 0 {
        ct
    } else {
        0
    }
}

unsafe fn get_name(el: &ComPtr<IUIAutomationElement>) -> String {
    let mut bstr: BSTR = null_mut();
    let vtbl = (*el.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_current_name)(el.as_ptr(), &mut bstr);
    if hr >= 0 {
        bstr_to_string_and_free(bstr)
    } else {
        String::new()
    }
}

unsafe fn get_first_child(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    el: &ComPtr<IUIAutomationElement>,
) -> Option<ComPtr<IUIAutomationElement>> {
    let mut child: *mut IUIAutomationElement = null_mut();
    let vtbl = (*walker.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_first_child_element)(walker.as_ptr(), el.as_ptr(), &mut child);
    if hr >= 0 {
        ComPtr::from_raw(child)
    } else {
        None
    }
}

unsafe fn get_next_sibling(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    el: &ComPtr<IUIAutomationElement>,
) -> Option<ComPtr<IUIAutomationElement>> {
    let mut next: *mut IUIAutomationElement = null_mut();
    let vtbl = (*walker.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_next_sibling_element)(walker.as_ptr(), el.as_ptr(), &mut next);
    if hr >= 0 {
        ComPtr::from_raw(next)
    } else {
        None
    }
}

unsafe fn get_value_pattern_string(el: &ComPtr<IUIAutomationElement>) -> Option<String> {
    let mut raw: *mut c_void = null_mut();
    let vtbl = (*el.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_current_pattern_as)(
        el.as_ptr(),
        UIA_VALUE_PATTERN_ID,
        &IID_IUI_AUTOMATION_VALUE_PATTERN,
        &mut raw,
    );
    if hr < 0 || raw.is_null() {
        return None;
    }
    let pat = ComPtr::from_raw(raw as *mut IUIAutomationValuePattern)?;
    let mut bstr: BSTR = null_mut();
    let p_vtbl = (*pat.as_ptr()).lp_vtbl;
    let hr2 = ((*p_vtbl).get_current_value)(pat.as_ptr(), &mut bstr);
    if hr2 >= 0 {
        Some(bstr_to_string_and_free(bstr))
    } else {
        None
    }
}

unsafe fn is_tab_selected(el: &ComPtr<IUIAutomationElement>) -> bool {
    let mut raw: *mut c_void = null_mut();
    let vtbl = (*el.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_current_pattern_as)(
        el.as_ptr(),
        UIA_SELECTION_ITEM_PATTERN_ID,
        &IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN,
        &mut raw,
    );
    if hr < 0 || raw.is_null() {
        return false;
    }
    let Some(pat) = ComPtr::from_raw(raw as *mut IUIAutomationSelectionItemPattern) else {
        return false;
    };
    let mut selected: i32 = 0;
    let p_vtbl = (*pat.as_ptr()).lp_vtbl;
    ((*p_vtbl).get_current_is_selected)(pat.as_ptr(), &mut selected) >= 0 && selected != 0
}

unsafe fn select_tab(el: &ComPtr<IUIAutomationElement>) -> bool {
    let mut raw: *mut c_void = null_mut();
    let vtbl = (*el.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_current_pattern_as)(
        el.as_ptr(),
        UIA_SELECTION_ITEM_PATTERN_ID,
        &IID_IUI_AUTOMATION_SELECTION_ITEM_PATTERN,
        &mut raw,
    );
    if hr < 0 || raw.is_null() {
        return false;
    }
    let Some(pat) = ComPtr::from_raw(raw as *mut IUIAutomationSelectionItemPattern) else {
        return false;
    };
    let p_vtbl = (*pat.as_ptr()).lp_vtbl;
    ((*p_vtbl).select)(pat.as_ptr()) >= 0
}

unsafe fn invoke_button(el: &ComPtr<IUIAutomationElement>) -> bool {
    let mut raw: *mut c_void = null_mut();
    let vtbl = (*el.as_ptr()).lp_vtbl;
    let hr = ((*vtbl).get_current_pattern_as)(
        el.as_ptr(),
        UIA_INVOKE_PATTERN_ID,
        &IID_IUI_AUTOMATION_INVOKE_PATTERN,
        &mut raw,
    );
    if hr < 0 || raw.is_null() {
        return false;
    }
    let Some(pat) = ComPtr::from_raw(raw as *mut IUIAutomationInvokePattern) else {
        return false;
    };
    let p_vtbl = (*pat.as_ptr()).lp_vtbl;
    ((*p_vtbl).invoke)(pat.as_ptr()) >= 0
}

const CLOSE_BUTTON_KEYWORDS: &[&str] = &[
    "close",
    "închid",
    "inchid",
    "schließ",
    "schliess",
    "fermer",
    "cerrar",
    "chiudi",
    "fechar",
    "zamkn",
    "sluit",
    "lukk",
    "stäng",
    "关闭",
    "關閉",
    "閉じる",
    "닫기",
    "закр",
];

const NON_CLOSE_TAB_BUTTON_KEYWORDS: &[&str] = &[
    "mute", "audio", "sound", "speaker", "pin", "sunet", "son", "ton",
];

unsafe fn collect_tab_buttons(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    parent: &ComPtr<IUIAutomationElement>,
    depth: u8,
    out: &mut Vec<(String, ComPtr<IUIAutomationElement>)>,
) {
    if depth > 2 {
        return;
    }
    let mut cur = get_first_child(walker, parent);
    while let Some(child) = cur {
        let next = get_next_sibling(walker, &child);
        let ct = get_control_type(&child);
        if ct == UIA_BUTTON_CONTROL_TYPE {
            let name = get_name(&child).to_lowercase();
            out.push((name, child));
        } else if ct != UIA_DOCUMENT_CONTROL_TYPE {
            collect_tab_buttons(walker, &child, depth + 1, out);
        }
        cur = next;
    }
}

/// Find and invoke the Close (`×`) button inside a `TabItem`, never clicking Mute/Audio/Pin buttons.
unsafe fn try_invoke_tab_close_button(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    tab: &ComPtr<IUIAutomationElement>,
) -> bool {
    let mut buttons = Vec::new();
    collect_tab_buttons(walker, tab, 0, &mut buttons);
    if buttons.is_empty() {
        return false;
    }

    // 1. Prefer an explicit localized Close button
    for (name, btn) in &buttons {
        if CLOSE_BUTTON_KEYWORDS.iter().any(|k| name.contains(k)) {
            return invoke_button(btn);
        }
    }

    // 2. Fallback: rightmost button inside the TabItem that is not a mute/audio/pin control
    for (name, btn) in buttons.iter().rev() {
        if !NON_CLOSE_TAB_BUTTON_KEYWORDS
            .iter()
            .any(|k| name.contains(k))
        {
            return invoke_button(btn);
        }
    }

    false
}

struct ChromeScan {
    tab_count: usize,
    matched_tab: Option<(String, String, ComPtr<IUIAutomationElement>)>,
    selected_tab: Option<ComPtr<IUIAutomationElement>>,
    matched_url: Option<String>,
    visited: usize,
}

unsafe fn walk_browser_chrome(
    walker: &ComPtr<IUIAutomationTreeWalker>,
    node: &ComPtr<IUIAutomationElement>,
    depth: u8,
    blocked_domains: &BTreeSet<String>,
    blocked_keywords: &BTreeSet<String>,
    keyword_exceptions: &BTreeSet<String>,
    scan: &mut ChromeScan,
) {
    if depth > 12 || scan.visited >= 500 || scan.matched_tab.is_some() {
        return;
    }
    let mut cur = get_first_child(walker, node);
    while let Some(child) = cur {
        let next = get_next_sibling(walker, &child);
        scan.visited += 1;
        if scan.visited >= 500 {
            break;
        }
        let ct = get_control_type(&child);
        // CRITICAL: Never enter web page Document subtrees (keeps scan <5ms and ignores ARIA tabs)
        if ct == UIA_DOCUMENT_CONTROL_TYPE {
            cur = next;
            continue;
        }
        if ct == UIA_TAB_ITEM_CONTROL_TYPE {
            scan.tab_count += 1;
            let name = get_name(&child);
            if let Some(matched) = window_title_matches_target_with_exceptions(
                &name,
                blocked_domains,
                blocked_keywords,
                keyword_exceptions,
            ) {
                scan.matched_tab = Some((name, matched, child));
                return;
            }
            if scan.selected_tab.is_none() && is_tab_selected(&child) {
                scan.selected_tab = Some(child);
            }
            // Don't recurse into benign TabItem children
            cur = next;
            continue;
        }
        if ct == UIA_EDIT_CONTROL_TYPE && scan.matched_url.is_none() {
            if let Some(val) = get_value_pattern_string(&child) {
                if let Some(matched) = url_matches_target_with_exceptions(
                    &val,
                    blocked_domains,
                    blocked_keywords,
                    keyword_exceptions,
                ) {
                    scan.matched_url = Some(matched);
                }
            }
            cur = next;
            continue;
        }
        walk_browser_chrome(
            walker,
            &child,
            depth + 1,
            blocked_domains,
            blocked_keywords,
            keyword_exceptions,
            scan,
        );
        if scan.matched_tab.is_some() {
            return;
        }
        cur = next;
    }
}

pub(crate) struct UiaTabSweepResult {
    pub closed_matches: Vec<String>,
    pub needs_ctrl_w_match: Option<String>,
    pub saw_any_tab: bool,
}

/// Inspect all tabs (active + background) and the address bar URL of a browser window via Windows
/// UI Automation, silently closing matching tabs via their UIA Close button without stealing focus.
pub(crate) fn close_matching_tabs_in_window(
    hwnd: HWND,
    blocked_domains: &BTreeSet<String>,
    blocked_keywords: &BTreeSet<String>,
    keyword_exceptions: &BTreeSet<String>,
) -> UiaTabSweepResult {
    let mut result = UiaTabSweepResult {
        closed_matches: Vec::new(),
        needs_ctrl_w_match: None,
        saw_any_tab: false,
    };

    unsafe {
        let hr_init = CoInitializeEx(null_mut(), COINIT_MULTITHREADED as u32);
        if hr_init < 0 && hr_init != RPC_E_CHANGED_MODE {
            return result;
        }

        let mut uia_raw: *mut c_void = null_mut();
        let hr_create = CoCreateInstance(
            &CLSID_CUI_AUTOMATION,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IUI_AUTOMATION,
            &mut uia_raw,
        );
        if hr_create < 0 || uia_raw.is_null() {
            return result;
        }
        let Some(uia) = ComPtr::from_raw(uia_raw as *mut IUIAutomation) else {
            return result;
        };

        let mut walker_raw: *mut IUIAutomationTreeWalker = null_mut();
        let uia_vtbl = (*uia.as_ptr()).lp_vtbl;
        if ((*uia_vtbl).get_control_view_walker)(uia.as_ptr(), &mut walker_raw) < 0 {
            return result;
        }
        let Some(walker) = ComPtr::from_raw(walker_raw) else {
            return result;
        };

        let mut prev_attempt: Option<(String, usize)> = None;

        // Re-scan up to 6 times per tick so multiple existing blocked tabs close immediately
        // without ever holding stale COM pointers across tab mutations.
        for _ in 0..6 {
            let mut root_raw: *mut IUIAutomationElement = null_mut();
            if ((*uia_vtbl).element_from_handle)(uia.as_ptr(), hwnd, &mut root_raw) < 0 {
                break;
            }
            let Some(root) = ComPtr::from_raw(root_raw) else {
                break;
            };

            let mut scan = ChromeScan {
                tab_count: 0,
                matched_tab: None,
                selected_tab: None,
                matched_url: None,
                visited: 0,
            };
            walk_browser_chrome(
                &walker,
                &root,
                0,
                blocked_domains,
                blocked_keywords,
                keyword_exceptions,
                &mut scan,
            );
            if scan.tab_count > 0 {
                result.saw_any_tab = true;
            }

            if let Some((tab_name, matched, tab_el)) = scan.matched_tab {
                let sig = (tab_name, scan.tab_count);
                if prev_attempt.as_ref() == Some(&sig) {
                    // Tab ignored Invoke (e.g. beforeunload prompt); stop looping this tick
                    break;
                }
                prev_attempt = Some(sig);

                if try_invoke_tab_close_button(&walker, &tab_el) {
                    result.closed_matches.push(matched);
                    std::thread::sleep(Duration::from_millis(60));
                    continue;
                }

                // Fallback (e.g. pinned tab with no Close button): select tab + request Ctrl+W
                let _ = select_tab(&tab_el);
                std::thread::sleep(Duration::from_millis(40));
                result.needs_ctrl_w_match = Some(matched);
                break;
            }

            if let Some(matched_url) = scan.matched_url {
                let sig = (format!("url:{}", matched_url), scan.tab_count);
                if prev_attempt.as_ref() == Some(&sig) {
                    break;
                }
                prev_attempt = Some(sig);

                if let Some(sel_tab) = scan.selected_tab {
                    if try_invoke_tab_close_button(&walker, &sel_tab) {
                        result.closed_matches.push(matched_url);
                        std::thread::sleep(Duration::from_millis(60));
                        continue;
                    }
                }
                result.needs_ctrl_w_match = Some(matched_url);
                break;
            }

            break;
        }
    }

    result
}

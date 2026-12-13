package com.control.app.accessibility

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Toast
import com.control.app.NativeEngine
import com.control.app.ui.BlockedOverlayActivity

/**
 * Watches foreground apps, browser tabs (address bar + WebView title), and Android Settings
 * tamper screens. Uses the Rust `dl-android-ffi` engine for immutability & keyword exceptions.
 *
 * When a browser tab matches a blocked domain or keyword, closes ONLY the offending tab
 * (via Tab Switcher close button, with about:blank / Back fallback) instead of closing the browser.
 */
class ControlAccessibilityService : AccessibilityService() {

    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var lastBlockTs: Long = 0L

    @Volatile
    private var closingTabInProgress: Boolean = false

    companion object {
        @Volatile
        var isRunning: Boolean = false
            private set

        private val BROWSER_PACKAGES = setOf(
            "com.android.chrome",
            "com.chrome.beta",
            "com.chrome.dev",
            "com.brave.browser",
            "com.microsoft.emmx",
            "org.mozilla.firefox",
            "com.sec.android.app.sbrowser",
            "com.opera.browser",
            "com.duckduckgo.mobile.android",
            "com.vivaldi.browser",
            "com.heytap.browser",
        )

        private val BROWSER_URL_BAR_IDS = listOf(
            "com.android.chrome:id/url_bar",
            "com.chrome.beta:id/url_bar",
            "com.chrome.dev:id/url_bar",
            "com.brave.browser:id/url_bar",
            "com.microsoft.emmx:id/url_bar",
            "com.vivaldi.browser:id/url_bar",
            "org.mozilla.firefox:id/mozac_browser_toolbar_url_view",
            "com.sec.android.app.sbrowser:id/location_bar_edit_text",
            "com.opera.browser:id/url_field",
            "com.duckduckgo.mobile.android:id/omnibarTextInput",
            "com.heytap.browser:id/search_box_text",
        )

        private val TAB_SWITCHER_BUTTON_IDS = listOf(
            "com.android.chrome:id/tab_switcher_button",
            "com.chrome.beta:id/tab_switcher_button",
            "com.chrome.dev:id/tab_switcher_button",
            "com.brave.browser:id/tab_switcher_button",
            "com.microsoft.emmx:id/tab_switcher_button",
            "com.vivaldi.browser:id/tab_switcher_button",
            "org.mozilla.firefox:id/counter_box",
            "com.sec.android.app.sbrowser:id/tab_manager_button",
        )

        private val TAB_CLOSE_BUTTON_IDS = listOf(
            "com.android.chrome:id/action_button",
            "com.chrome.beta:id/action_button",
            "com.brave.browser:id/action_button",
            "com.microsoft.emmx:id/action_button",
            "com.vivaldi.browser:id/action_button",
            "org.mozilla.firefox:id/mozac_browser_tabstray_close",
            "com.sec.android.app.sbrowser:id/tab_close_button",
        )
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        isRunning = true
        NativeEngine.ensureInitialized(this)
    }

    override fun onDestroy() {
        isRunning = false
        mainHandler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString()?.trim()?.lowercase() ?: return
        if (pkg.isEmpty() || pkg == packageName) return

        // 1. Blocked foreground app check
        if (NativeEngine.checkPackage(this, pkg)) {
            enforceAppBlock("App '$pkg' is blocked during active lockout.")
            return
        }

        val root = rootInActiveWindow ?: return

        // 2. Settings / PackageInstaller tamper protection while locked
        if (pkg.contains("settings") || pkg.contains("packageinstaller") || pkg.contains("securitycenter")) {
            val text = collectSummaryText(root, 40)
            if (NativeEngine.checkSettingsTamper(this, pkg, text)) {
                enforceAppBlock("Protected Control settings cannot be modified while locked.")
                return
            }
        }

        // 3. Browser tab inspection (URL bar when not mid-typing + WebView page title)
        if (pkg in BROWSER_PACKAGES) {
            if (closingTabInProgress) return
            val candidates = collectBrowserCandidates(root)
            for (candidate in candidates) {
                val hit = NativeEngine.checkUrl(this, candidate)
                if (hit != null) {
                    closeOffendingBrowserTab(root, pkg, hit)
                    return
                }
            }
        }
    }

    override fun onInterrupt() {
        // Required override
    }

    /**
     * Collects browser URL bar text (only when unfocused so typing an exception word like
     * "spornic" doesn't false-trigger mid-word) plus active WebView title/contentDescription.
     */
    private fun collectBrowserCandidates(root: AccessibilityNodeInfo): List<String> {
        val out = mutableListOf<String>()
        for (viewId in BROWSER_URL_BAR_IDS) {
            val nodes = root.findAccessibilityNodeInfosByViewId(viewId)
            if (!nodes.isNullOrEmpty()) {
                val node = nodes[0]
                if (!node.isFocused) {
                    val txt = node.text?.toString()?.trim()
                    if (!txt.isNullOrBlank()) out.add(txt)
                }
            }
        }

        // Also inspect WebView page title so scrolling (which hides Chrome's toolbar) cannot bypass
        val stack = ArrayDeque<AccessibilityNodeInfo>()
        stack.addLast(root)
        var visited = 0
        while (stack.isNotEmpty() && visited < 45) {
            val cur = stack.removeLast()
            visited++
            val cls = cur.className?.toString().orEmpty()
            if (cls == "android.webkit.WebView") {
                cur.text?.toString()?.trim()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
                cur.contentDescription?.toString()?.trim()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
            }
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { stack.addLast(it) }
            }
        }
        return out
    }

    /**
     * Closes ONLY the offending tab in the browser without killing the whole browser session.
     * Strategy:
     *  1) Click browser's tab_switcher_button -> click the matching tab's close button.
     *  2) Fallback: replace URL bar with about:blank + IME Enter, or GLOBAL_ACTION_BACK + overlay.
     */
    private fun closeOffendingBrowserTab(root: AccessibilityNodeInfo, pkg: String, hit: String) {
        val now = System.currentTimeMillis()
        if (now - lastBlockTs < 1500L) return
        lastBlockTs = now
        closingTabInProgress = true

        val switcherBtn = findFirstClickableNode(root, TAB_SWITCHER_BUTTON_IDS)
        if (switcherBtn != null) {
            switcherBtn.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            mainHandler.postDelayed({
                try {
                    val closed = closeMatchingTabsInSwitcher()
                    if (closed) {
                        Toast.makeText(
                            this,
                            "Control closed blocked tab ($hit)",
                            Toast.LENGTH_SHORT,
                        ).show()
                    } else {
                        // Return from tab switcher and fallback cleanly
                        performGlobalAction(GLOBAL_ACTION_BACK)
                        enforceAppBlock("Blocked website/keyword ($hit)")
                    }
                } finally {
                    mainHandler.postDelayed({ closingTabInProgress = false }, 500L)
                }
            }, 300L)
            return
        }

        // Fallback for Custom Tabs / browsers without tab_switcher_button
        if (!navigateUrlBarToBlank(root)) {
            performGlobalAction(GLOBAL_ACTION_BACK)
            enforceAppBlock("Blocked website/keyword ($hit)")
        } else {
            Toast.makeText(this, "Control blocked tab ($hit)", Toast.LENGTH_SHORT).show()
        }
        mainHandler.postDelayed({ closingTabInProgress = false }, 700L)
    }

    private fun closeMatchingTabsInSwitcher(): Boolean {
        val roots = mutableListOf<AccessibilityNodeInfo>()
        rootInActiveWindow?.let { roots.add(it) }
        for (w in windows) {
            w.root?.let { r -> if (!roots.contains(r)) roots.add(r) }
        }

        val closeButtons = mutableListOf<AccessibilityNodeInfo>()
        for (r in roots) {
            for (id in TAB_CLOSE_BUTTON_IDS) {
                r.findAccessibilityNodeInfosByViewId(id)?.let { closeButtons.addAll(it) }
            }
            if (closeButtons.isEmpty()) {
                collectCloseButtonsByDesc(r, closeButtons, 80)
            }
        }
        if (closeButtons.isEmpty()) return false

        // Pass 1: Close every tab whose close-button description or parent card matches a blocked rule
        var closedAny = false
        for (btn in closeButtons) {
            val desc = btn.contentDescription?.toString().orEmpty()
            val parentText = btn.parent?.let { collectSummaryText(it, 8) }.orEmpty()
            val combined = "$desc $parentText"
            if (NativeEngine.checkUrl(this, combined) != null) {
                if (btn.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                    closedAny = true
                }
            }
        }
        if (closedAny) return true

        // Pass 2: If URL matched but tab title/locale didn't contain the keyword, close the selected/first tab
        val selected = closeButtons.firstOrNull { it.parent?.isSelected == true } ?: closeButtons.first()
        return selected.performAction(AccessibilityNodeInfo.ACTION_CLICK)
    }

    private fun collectCloseButtonsByDesc(
        node: AccessibilityNodeInfo,
        out: MutableList<AccessibilityNodeInfo>,
        maxNodes: Int,
    ) {
        val stack = ArrayDeque<AccessibilityNodeInfo>()
        stack.addLast(node)
        var visited = 0
        while (stack.isNotEmpty() && visited < maxNodes) {
            val cur = stack.removeLast()
            visited++
            val desc = cur.contentDescription?.toString()?.lowercase().orEmpty()
            if (cur.isClickable && desc.contains("close") && desc.contains("tab")) {
                out.add(cur)
            }
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { stack.addLast(it) }
            }
        }
    }

    private fun navigateUrlBarToBlank(root: AccessibilityNodeInfo): Boolean {
        for (viewId in BROWSER_URL_BAR_IDS) {
            val nodes = root.findAccessibilityNodeInfosByViewId(viewId)
            if (!nodes.isNullOrEmpty()) {
                val urlBar = nodes[0]
                urlBar.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                val args = Bundle().apply {
                    putCharSequence(
                        AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                        "about:blank",
                    )
                }
                if (urlBar.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        urlBar.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
                    }
                    return true
                }
            }
        }
        return false
    }

    private fun findFirstClickableNode(
        root: AccessibilityNodeInfo,
        ids: List<String>,
    ): AccessibilityNodeInfo? {
        for (id in ids) {
            val nodes = root.findAccessibilityNodeInfosByViewId(id)
            if (!nodes.isNullOrEmpty()) {
                val n = nodes[0]
                if (n.isClickable) return n
                if (n.parent?.isClickable == true) return n.parent
            }
        }
        return null
    }

    private fun collectSummaryText(node: AccessibilityNodeInfo?, maxNodes: Int): String {
        if (node == null) return ""
        val sb = StringBuilder()
        val stack = ArrayDeque<AccessibilityNodeInfo>()
        stack.addLast(node)
        var visited = 0
        while (stack.isNotEmpty() && visited < maxNodes) {
            val cur = stack.removeLast()
            visited++
            cur.text?.let { sb.append(it).append(' ') }
            cur.contentDescription?.let { sb.append(it).append(' ') }
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { stack.addLast(it) }
            }
        }
        return sb.toString()
    }

    private fun enforceAppBlock(reason: String) {
        val now = System.currentTimeMillis()
        if (now - lastBlockTs < 650L) return
        lastBlockTs = now
        performGlobalAction(GLOBAL_ACTION_HOME)
        val intent = Intent(this, BlockedOverlayActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(BlockedOverlayActivity.EXTRA_REASON, reason)
        }
        runCatching { startActivity(intent) }
    }
}

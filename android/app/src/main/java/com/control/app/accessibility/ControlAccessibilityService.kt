package com.control.app.accessibility

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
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
 * via the browser's Tab Switcher (polling across animation frames so it never minimizes Chrome).
 */
class ControlAccessibilityService : AccessibilityService() {

    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var lastBlockTs: Long = 0L

    @Volatile
    private var closingTabInProgress: Boolean = false

    companion object {
        private const val TAG = "ControlAcc"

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
            "com.android.chrome:id/close_button",
            "com.android.chrome:id/tab_close_button",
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
        Log.i(TAG, "ControlAccessibilityService connected")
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
            val appName = runCatching {
                val ai = packageManager.getApplicationInfo(pkg, 0)
                packageManager.getApplicationLabel(ai).toString().trim().ifBlank { pkg }
            }.getOrDefault(pkg)
            enforceAppBlock("$appName is blocked during active lockout.")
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

        // 3. Browser tab inspection (event title + URL bar + BFS WebView title/search/headings)
        if (pkg in BROWSER_PACKAGES) {
            if (closingTabInProgress) return
            val candidates = collectBrowserCandidates(event, root)
            for (candidate in candidates) {
                val hit = NativeEngine.checkUrl(this, candidate)
                if (hit != null) {
                    Log.i(TAG, "Matched blocked browser tab: hit=$hit pkg=$pkg")
                    closeOffendingBrowserTab(root, hit)
                    return
                }
            }
        }
    }

    override fun onInterrupt() {
        // Required override
    }

    /**
     * Collects high-signal browser candidates across all active windows:
     * 1) Window-state event title (Chrome broadcasts loaded tab <title> here)
     * 2) Browser URL bar (unfocused, OR focused if it already looks like a full URL with / or ? or ://)
     * 3) Breadth-first scan (250 nodes) to reliably reach android.webkit.WebView past Chrome's toolbar,
     *    capturing WebView <title>, unfocused search EditTexts, and page headings.
     */
    private fun collectBrowserCandidates(
        event: AccessibilityEvent,
        root: AccessibilityNodeInfo,
    ): List<String> {
        val out = LinkedHashSet<String>()

        // 1. Event title on window state changes
        if (event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
            event.contentDescription?.toString()?.trim()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
            for (t in event.text) {
                t?.toString()?.trim()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
            }
        }

        val roots = mutableListOf(root)
        for (w in windows) {
            w.root?.let { r -> if (!roots.contains(r)) roots.add(r) }
        }

        // 2. Browser URL bar across all windows
        for (r in roots) {
            for (viewId in BROWSER_URL_BAR_IDS) {
                val nodes = r.findAccessibilityNodeInfosByViewId(viewId)
                if (!nodes.isNullOrEmpty()) {
                    val node = nodes[0]
                    val txt = node.text?.toString()?.trim().orEmpty()
                    val desc = node.contentDescription?.toString()?.trim().orEmpty()
                    val looksLikeFullUrl = txt.contains("://") || txt.contains('/') || txt.contains('?')
                    if (!node.isFocused || looksLikeFullUrl) {
                        if (txt.isNotBlank()) out.add(txt)
                        if (desc.isNotBlank()) out.add(desc)
                    }
                }
            }
        }

        // 3. Breadth-First Search (FIFO) to reach android.webkit.WebView past Chrome's toolbar
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.addLast(root)
        var visited = 0
        var webViewRoot: AccessibilityNodeInfo? = null
        while (queue.isNotEmpty() && visited < 220) {
            val cur = queue.removeFirst()
            visited++
            val cls = cur.className?.toString().orEmpty()
            if (cls == "android.webkit.WebView") {
                webViewRoot = cur
                cur.text?.toString()?.trim()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
                cur.contentDescription?.toString()?.trim()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
                break
            }
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { queue.addLast(it) }
            }
        }

        // 4. Inspect inside WebView for unfocused search boxes (Google/Bing/YouTube) & headings
        if (webViewRoot != null) {
            val wq = ArrayDeque<AccessibilityNodeInfo>()
            wq.addLast(webViewRoot)
            var wVisited = 0
            var headingsFound = 0
            while (wq.isNotEmpty() && wVisited < 80) {
                val cur = wq.removeFirst()
                wVisited++
                val cls = cur.className?.toString().orEmpty()
                val isEdit = cls.endsWith("EditText")
                val isHeading = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && cur.isHeading
                if (isEdit && !cur.isFocused) {
                    cur.text?.toString()?.trim()?.takeIf { it.isNotBlank() }?.let { out.add(it) }
                } else if (isHeading && headingsFound < 6) {
                    val t = cur.text?.toString()?.trim()
                    if (!t.isNullOrBlank()) {
                        out.add(t)
                        headingsFound++
                    }
                }
                for (i in 0 until cur.childCount) {
                    cur.getChild(i)?.let { wq.addLast(it) }
                }
            }
        }

        return out.toList()
    }

    /**
     * Closes ONLY the offending tab in the browser without minimizing Chrome to Home.
     * Clicks tab_switcher_button and polls every 120ms (up to 8 attempts) until Chrome's
     * Tab Grid finishes animating and exposes the tab close button.
     */
    private fun closeOffendingBrowserTab(root: AccessibilityNodeInfo, hit: String) {
        val now = System.currentTimeMillis()
        if (now - lastBlockTs < 1500L) return
        lastBlockTs = now
        closingTabInProgress = true

        val switcherBtn = findFirstClickableNode(root, TAB_SWITCHER_BUTTON_IDS)
        if (switcherBtn != null) {
            val clicked = switcherBtn.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            Log.i(TAG, "Clicked tab_switcher_button=$clicked for hit=$hit")
            mainHandler.postDelayed({ attemptCloseInSwitcher(hit, 1, 8) }, 150L)
            return
        }

        // Fallback for Custom Tabs / browsers without tab_switcher_button (never minimize Chrome)
        if (!navigateUrlBarToBlank(root)) {
            performGlobalAction(GLOBAL_ACTION_BACK)
        }
        Toast.makeText(this, "Control blocked tab ($hit)", Toast.LENGTH_SHORT).show()
        mainHandler.postDelayed({ closingTabInProgress = false }, 700L)
    }

    private fun attemptCloseInSwitcher(hit: String, attempt: Int, maxAttempts: Int) {
        val closed = closeMatchingTabsInSwitcher(allowFallbackSelected = attempt >= 3)
        Log.i(TAG, "Tab switcher close attempt=$attempt/$maxAttempts closed=$closed hit=$hit")
        if (closed) {
            Toast.makeText(this, "Control closed blocked tab ($hit)", Toast.LENGTH_SHORT).show()
            mainHandler.postDelayed({ closingTabInProgress = false }, 500L)
            return
        }
        if (attempt < maxAttempts) {
            mainHandler.postDelayed({ attemptCloseInSwitcher(hit, attempt + 1, maxAttempts) }, 120L)
        } else {
            // Do NOT minimize Chrome via GLOBAL_ACTION_HOME; navigate back cleanly
            performGlobalAction(GLOBAL_ACTION_BACK)
            mainHandler.postDelayed({
                rootInActiveWindow?.let { r ->
                    if (!navigateUrlBarToBlank(r)) {
                        performGlobalAction(GLOBAL_ACTION_BACK)
                    }
                }
                closingTabInProgress = false
            }, 250L)
        }
    }

    private fun closeMatchingTabsInSwitcher(allowFallbackSelected: Boolean): Boolean {
        val roots = mutableListOf<AccessibilityNodeInfo>()
        rootInActiveWindow?.let { roots.add(it) }
        for (w in windows) {
            w.root?.let { r -> if (!roots.contains(r)) roots.add(r) }
        }

        val closeButtons = mutableListOf<AccessibilityNodeInfo>()
        for (r in roots) {
            for (id in TAB_CLOSE_BUTTON_IDS) {
                r.findAccessibilityNodeInfosByViewId(id)?.let { list ->
                    for (node in list) {
                        if (node.isVisibleToUser && node.isClickable) {
                            closeButtons.add(node)
                        }
                    }
                }
            }
            if (closeButtons.isEmpty()) {
                collectCloseButtonsByDesc(r, closeButtons, 100)
            }
        }
        if (closeButtons.isEmpty()) return false

        // Pass 1: Close every tab whose close-button description or tab card text matches a blocked rule
        var closedAny = false
        for (btn in closeButtons) {
            val desc = btn.contentDescription?.toString().orEmpty()
            val parentText = btn.parent?.let { collectSummaryText(it, 10) }.orEmpty()
            val grandParentText = btn.parent?.parent?.let { collectSummaryText(it, 14) }.orEmpty()
            val combined = "$desc $parentText $grandParentText"
            if (NativeEngine.checkUrl(this, combined) != null) {
                if (btn.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                    Log.i(TAG, "Closed matching tab card via Pass 1: desc=$desc")
                    closedAny = true
                }
            }
        }
        if (closedAny) return true

        // Pass 2 (after attempt 3 so titles have populated): close the selected or newest (last) tab
        if (!allowFallbackSelected) return false
        val target = closeButtons.firstOrNull {
            it.isSelected || it.parent?.isSelected == true || it.parent?.parent?.isSelected == true
        } ?: closeButtons.last()
        val ok = target.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        Log.i(TAG, "Closed active/newest tab via Pass 2: ok=$ok totalButtons=${closeButtons.size}")
        return ok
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
            if (cur.isVisibleToUser && cur.isClickable && desc.contains("close") && desc.contains("tab")) {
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

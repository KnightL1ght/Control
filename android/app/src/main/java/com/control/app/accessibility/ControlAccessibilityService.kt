package com.control.app.accessibility

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.control.app.NativeEngine
import com.control.app.ui.BlockedOverlayActivity

/**
 * Watches foreground apps, browser address bars, and Android Settings tamper screens.
 * Uses the Rust `dl-android-ffi` engine for consistent immutability & keyword exceptions.
 */
class ControlAccessibilityService : AccessibilityService() {

    @Volatile
    private var lastBlockTs: Long = 0L

    companion object {
        @Volatile
        var isRunning: Boolean = false
            private set

        private val BROWSER_URL_BAR_IDS = listOf(
            "com.android.chrome:id/url_bar",
            "com.chrome.beta:id/url_bar",
            "com.brave.browser:id/url_bar",
            "com.microsoft.emmx:id/url_bar",
            "org.mozilla.firefox:id/mozac_browser_toolbar_url_view",
            "com.sec.android.app.sbrowser:id/location_bar_edit_text",
            "com.opera.browser:id/url_field",
            "com.duckduckgo.mobile.android:id/omnibarTextInput",
        )
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        isRunning = true
        NativeEngine.ensureInitialized(this)
    }

    override fun onDestroy() {
        isRunning = false
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        val pkg = event.packageName?.toString()?.trim()?.lowercase() ?: return
        if (pkg.isEmpty() || pkg == packageName) return

        // 1. Blocked foreground app check
        if (NativeEngine.checkPackage(this, pkg)) {
            enforceBlock("App '$pkg' is blocked during active lockout.")
            return
        }

        val root = rootInActiveWindow ?: return

        // 2. Settings / PackageInstaller tamper protection while locked
        if (pkg.contains("settings") || pkg.contains("packageinstaller") || pkg.contains("securitycenter")) {
            val text = collectSummaryText(root, 40)
            if (NativeEngine.checkSettingsTamper(this, pkg, text)) {
                enforceBlock("Protected Control settings cannot be modified while locked.")
                return
            }
        }

        // 3. Browser address bar URL + keyword (with mask-before-match exceptions)
        val urlText = findBrowserUrl(root)
        if (!urlText.isNullOrBlank()) {
            val hit = NativeEngine.checkUrl(this, urlText)
            if (hit != null) {
                performGlobalAction(GLOBAL_ACTION_BACK)
                enforceBlock("Blocked website/keyword ($hit)")
                return
            }
        }
    }

    override fun onInterrupt() {
        // Required override
    }

    private fun findBrowserUrl(root: AccessibilityNodeInfo): String? {
        for (viewId in BROWSER_URL_BAR_IDS) {
            val nodes = root.findAccessibilityNodeInfosByViewId(viewId)
            if (!nodes.isNullOrEmpty()) {
                val txt = nodes[0].text?.toString()
                if (!txt.isNullOrBlank()) return txt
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

    private fun enforceBlock(reason: String) {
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

package com.control.app.accessibility

import android.accessibilityservice.AccessibilityService
import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import android.util.Log
import android.view.KeyEvent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Toast
import com.control.app.NativeEngine
import com.control.app.admin.DeviceOwnerController
import com.control.app.ui.BlockedOverlayActivity
import com.control.app.ui.MainActivity
import java.util.Collections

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

    @Volatile
    private var forceStoppingPkg: String? = null

    @Volatile
    private var forceStoppingAppName: String = ""

    @Volatile
    private var forceStopButtonClicked: Boolean = false

    @Volatile
    private var forceStopDeadlineMs: Long = 0L

    @Volatile
    private var sweepModeActive: Boolean = false

    @Volatile
    private var sweepReturnToControl: Boolean = false

    private val pendingForceStopQueue = ArrayDeque<Pair<String, String>>()
    private val sweptFriendlyNames = mutableListOf<String>()
    private var forceStopTimeoutRunnable: Runnable? = null

    @Volatile
    private var dynamicBrowserPackages: Set<String> = BROWSER_PACKAGES

    @Volatile
    private var dynamicProtectedPackages: Set<String> = emptySet()

    @Volatile
    private var lastDiscoveryRefreshMs: Long = 0L

    companion object {
        private const val TAG = "ControlAcc"

        private val TAMPER_ACTIVITY_SUFFIXES = listOf(
            "DeviceAdminAdd",
            "DateTimeSettings",
            "ZonePicker",
            "VpnSettings",
            "ToggleAccessibilityServicePreferenceFragment",
            "UninstallerActivity",
        )

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        private var instance: ControlAccessibilityService? = null

        private val enforcedBlockedPackages: MutableSet<String> =
            Collections.synchronizedSet(mutableSetOf<String>())

        fun triggerBackgroundSweep(packages: List<String>, returnToControl: Boolean) {
            val svc = instance ?: return
            svc.mainHandler.post {
                svc.enqueueSweep(packages, returnToControl)
            }
        }

        fun resetEnforcedPackages() {
            enforcedBlockedPackages.clear()
        }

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
            "com.google.android.googlequicksearchbox",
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
        instance = this
        NativeEngine.ensureInitialized(this)
        refreshDynamicPackages(force = true)
        Log.i(TAG, "ControlAccessibilityService connected")
    }

    private fun refreshDynamicPackages(force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force && now - lastDiscoveryRefreshMs < 300_000L) return
        lastDiscoveryRefreshMs = now

        // Discover all installed browsers dynamically via https:// intent
        val browsers = HashSet(BROWSER_PACKAGES)
        runCatching {
            val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"))
            val resolved = packageManager.queryIntentActivities(viewIntent, 0)
            for (ri in resolved) {
                ri.activityInfo?.packageName?.lowercase()?.takeIf { it.isNotBlank() }?.let {
                    browsers.add(it)
                }
            }
        }
        dynamicBrowserPackages = browsers

        // Dynamically protect active launcher, default dialer, default SMS, and enabled IMEs
        val protectedSet = HashSet<String>()
        runCatching {
            val homeIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
            packageManager.resolveActivity(homeIntent, 0)?.activityInfo?.packageName?.lowercase()?.let {
                protectedSet.add(it)
            }
        }
        runCatching {
            val tm = getSystemService(Context.TELECOM_SERVICE) as? TelecomManager
            tm?.defaultDialerPackage?.lowercase()?.let { protectedSet.add(it) }
        }
        runCatching {
            Telephony.Sms.getDefaultSmsPackage(this)?.lowercase()?.let { protectedSet.add(it) }
        }
        runCatching {
            val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.enabledInputMethodList?.forEach { imi ->
                imi.packageName?.lowercase()?.let { protectedSet.add(it) }
            }
        }
        dynamicProtectedPackages = protectedSet
    }

    override fun onDestroy() {
        isRunning = false
        if (instance === this) instance = null
        mainHandler.removeCallbacksAndMessages(null)
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return
        // Zero-IPC unlocked fast path: do nothing when unlocked and not finishing a Force Stop
        if (!NativeEngine.isLockedFast && forceStoppingPkg == null) return
        refreshDynamicPackages(force = false)

        val pkg = event.packageName?.toString()?.trim()?.lowercase() ?: return
        if (pkg.isEmpty() || pkg == packageName) return

        // 0. If we are mid-way through automated Force Stop on a blocked app, advance it cleanly
        val activeForcePkg = forceStoppingPkg
        if (activeForcePkg != null) {
            if (System.currentTimeMillis() > forceStopDeadlineMs) {
                finishForceStop("$forceStoppingAppName was stopped and blocked.")
                return
            }
            if (pkg != activeForcePkg) {
                val rootNow = rootInActiveWindow
                if (rootNow != null) {
                    val summary = collectSummaryText(rootNow, 30)
                    // Still protect Control's own App Info even during a Force Stop flow
                    if (NativeEngine.checkSettingsTamper(this, pkg, summary)) {
                        forceStoppingPkg = null
                        enforceAppBlock("Protected Control settings cannot be modified while locked.")
                        return
                    }
                    tryAdvanceForceStop()
                }
            }
            return
        }

        // 1. Blocked foreground app check -> truly KILL the app (skip dynamically protected OS/IME/launcher)
        if (pkg !in dynamicProtectedPackages && NativeEngine.checkPackage(this, pkg)) {
            killAndBlockApp(pkg, resolveFriendlyName(pkg), isSweep = false)
            return
        }

        // 1b. Also check all active windows (catches YouTube PiP / split-screen floating windows!)
        for (w in windows) {
            val wPkg = w.root?.packageName?.toString()?.trim()?.lowercase() ?: continue
            if (wPkg.isNotEmpty() && wPkg != packageName &&
                wPkg !in dynamicProtectedPackages &&
                NativeEngine.checkPackage(this, wPkg)
            ) {
                killAndBlockApp(wPkg, resolveFriendlyName(wPkg), isSweep = false)
                return
            }
        }

        // 2. Settings / PackageInstaller tamper protection while locked (language-independent className + text)
        if (pkg.contains("settings") || pkg.contains("packageinstaller") || pkg.contains("securitycenter")) {
            val clsName = event.className?.toString().orEmpty()
            if (TAMPER_ACTIVITY_SUFFIXES.any { clsName.endsWith(it) }) {
                enforceAppBlock("Protected Control settings cannot be modified while locked.")
                return
            }
            val rootForSettings = rootInActiveWindow
            if (rootForSettings != null) {
                val text = collectSummaryText(rootForSettings, 40)
                if (NativeEngine.checkSettingsTamper(this, pkg, text)) {
                    enforceAppBlock("Protected Control settings cannot be modified while locked.")
                    return
                }
            }
        }

        val root = rootInActiveWindow ?: return

        // 3. Browser tab inspection (event title + URL bar + BFS WebView title/search/headings)
        if (pkg in dynamicBrowserPackages) {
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
                        val submitted = urlBar.performAction(
                            AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id
                        )
                        if (submitted) return true
                    }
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

    private fun resolveFriendlyName(pkg: String): String {
        return runCatching {
            val ai = packageManager.getApplicationInfo(pkg, 0)
            packageManager.getApplicationLabel(ai).toString().trim().ifBlank { pkg }
        }.getOrDefault(pkg)
    }

    /**
     * Sweeps newly blocked apps that may already be running in the background (e.g. YouTube
     * playing audio/video when a lockout or Work Hours schedule starts).
     */
    private fun enqueueSweep(packages: List<String>, returnToControl: Boolean) {
        val newlyBlocked = packages
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && it != packageName && enforcedBlockedPackages.add(it) }
        if (newlyBlocked.isEmpty()) return

        Log.i(TAG, "Background sweep triggered for ${newlyBlocked.size} app(s): $newlyBlocked")
        // Cut audio/video playback immediately (<50ms) & kill background processes
        stopMediaPlayback()
        for (p in newlyBlocked) {
            killBackgroundApp(p)
        }

        // Device Owner already force-stops via OS-level setPackagesSuspended
        if (DeviceOwnerController.isDeviceOwner(this)) return

        // Background schedule sweeps (!returnToControl) stay silent for non-visible apps so we
        // don't hijack the screen when a schedule kicks in; only interactively Force-Stop if
        // the user just started a lock manually (returnToControl=true) OR the app is visible now.
        val visiblePkgs = buildSet {
            rootInActiveWindow?.packageName?.toString()?.trim()?.lowercase()?.let { add(it) }
            for (w in windows) {
                w.root?.packageName?.toString()?.trim()?.lowercase()?.let { add(it) }
            }
        }
        val toForceStop = if (returnToControl) {
            newlyBlocked
        } else {
            newlyBlocked.filter { it in visiblePkgs }
        }
        if (toForceStop.isEmpty()) return

        for (p in toForceStop) {
            val pair = p to resolveFriendlyName(p)
            if (pendingForceStopQueue.none { it.first == p } && forceStoppingPkg != p) {
                pendingForceStopQueue.addLast(pair)
            }
        }
        if (forceStoppingPkg == null && pendingForceStopQueue.isNotEmpty()) {
            sweepModeActive = true
            sweepReturnToControl = returnToControl
            sweptFriendlyNames.clear()
            processNextForceStopInQueue()
        }
    }

    private fun processNextForceStopInQueue() {
        val next = pendingForceStopQueue.removeFirstOrNull()
        if (next == null) {
            val wasReturnToControl = sweepReturnToControl
            val names = sweptFriendlyNames.distinct()
            sweepModeActive = false
            sweepReturnToControl = false
            sweptFriendlyNames.clear()

            if (wasReturnToControl) {
                val intent = Intent(this, MainActivity::class.java).apply {
                    addFlags(
                        Intent.FLAG_ACTIVITY_NEW_TASK or
                            Intent.FLAG_ACTIVITY_SINGLE_TOP or
                            Intent.FLAG_ACTIVITY_CLEAR_TOP
                    )
                }
                runCatching { startActivity(intent) }
            } else {
                performGlobalAction(GLOBAL_ACTION_HOME)
            }
            if (names.isNotEmpty()) {
                Toast.makeText(this, "Control stopped: ${names.joinToString(", ")}", Toast.LENGTH_SHORT).show()
            }
            return
        }
        val (pkg, appName) = next
        sweptFriendlyNames.add(appName)
        launchForceStopForPackage(pkg, appName)
    }

    /**
     * Immediately stops media playback (kills YouTube/Spotify audio & prevents PiP),
     * kills background processes, and triggers automated App Info -> Force Stop when
     * Device Owner is not active so blocked apps cannot keep running in the background.
     */
    private fun killAndBlockApp(pkg: String, appName: String, isSweep: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!isSweep && now - lastBlockTs < 1200L) return
        lastBlockTs = now
        enforcedBlockedPackages.add(pkg)

        // Layer 1: Immediately cut audio/video playback so PiP & background audio stop in <50ms
        stopMediaPlayback()
        // Layer 2: Request background process kill
        killBackgroundApp(pkg)

        // Layer 3: If Device Owner is active, OS-level setPackagesSuspended already force-stops it
        if (DeviceOwnerController.isDeviceOwner(this)) {
            enforceAppBlock("$appName is blocked during active lockout.")
            mainHandler.postDelayed({ killBackgroundApp(pkg) }, 350L)
            return
        }

        // Layer 4: Automated App Info -> Force Stop (true kernel force-stop without root/DPC)
        sweepModeActive = false
        sweepReturnToControl = false
        launchForceStopForPackage(pkg, appName)
    }

    private fun launchForceStopForPackage(pkg: String, appName: String) {
        val now = System.currentTimeMillis()
        forceStoppingPkg = pkg
        forceStoppingAppName = appName
        forceStopButtonClicked = false
        forceStopDeadlineMs = now + 2600L

        forceStopTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        val timeout = Runnable {
            if (forceStoppingPkg != null) {
                finishForceStop("$appName is blocked during active lockout.")
            }
        }
        forceStopTimeoutRunnable = timeout
        mainHandler.postDelayed(timeout, 2600L)

        val settingsIntent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:$pkg")
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_NO_ANIMATION or
                    Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS
            )
        }
        val launched = runCatching { startActivity(settingsIntent) }.isSuccess
        if (!launched) {
            finishForceStop("$appName is blocked during active lockout.")
            return
        }
        mainHandler.postDelayed({ pollForceStopStep(1) }, 220L)
    }

    private fun pollForceStopStep(attempt: Int) {
        if (forceStoppingPkg == null) return
        if (System.currentTimeMillis() > forceStopDeadlineMs || attempt > 10) {
            finishForceStop("$forceStoppingAppName is blocked during active lockout.")
            return
        }
        tryAdvanceForceStop()
        if (forceStoppingPkg != null) {
            mainHandler.postDelayed({ pollForceStopStep(attempt + 1) }, 180L)
        }
    }

    private fun tryAdvanceForceStop() {
        val targetPkg = forceStoppingPkg ?: return
        val roots = mutableListOf<AccessibilityNodeInfo>()
        // Prioritize topmost windows (dialogs/bottom sheets) first
        for (w in windows.reversed()) {
            w.root?.let { r -> if (!roots.contains(r)) roots.add(r) }
        }
        rootInActiveWindow?.let { r -> if (!roots.contains(r)) roots.add(r) }

        if (!forceStopButtonClicked) {
            for (r in roots) {
                val btn = findForceStopActionNode(r, isConfirmStep = false) ?: continue
                if (!btn.isEnabled) {
                    // Already grayed out -> app is already dead!
                    Log.i(TAG, "Force stop already disabled for $targetPkg (already stopped)")
                    finishForceStop("$forceStoppingAppName was stopped and blocked.")
                    return
                }
                if (btn.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                    Log.i(TAG, "Clicked Force Stop button for $targetPkg")
                    forceStopButtonClicked = true
                    return
                }
            }
        } else {
            // Confirm dialog / OxygenOS bottom sheet: look for button1 or confirm "Force stop"/"OK"
            for (r in roots) {
                val confirm = findForceStopActionNode(r, isConfirmStep = true) ?: continue
                if (confirm.isEnabled && confirm.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                    Log.i(TAG, "Confirmed Force Stop for $targetPkg")
                    val name = forceStoppingAppName
                    forceStoppingPkg = null
                    forceStopButtonClicked = false
                    forceStopTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
                    mainHandler.postDelayed({
                        killBackgroundApp(targetPkg)
                        if (sweepModeActive) {
                            processNextForceStopInQueue()
                        } else {
                            showBlockedOverlay("$name was stopped and blocked.")
                        }
                    }, 150L)
                    return
                }
            }
        }
    }

    private fun findForceStopActionNode(
        root: AccessibilityNodeInfo,
        isConfirmStep: Boolean,
    ): AccessibilityNodeInfo? {
        if (isConfirmStep) {
            val btn1 = root.findAccessibilityNodeInfosByViewId("android:id/button1")
            if (!btn1.isNullOrEmpty() && btn1[0].isVisibleToUser && btn1[0].isClickable) {
                return btn1[0]
            }
        }
        val queue = ArrayDeque<AccessibilityNodeInfo>()
        queue.addLast(root)
        var visited = 0
        val matches = mutableListOf<AccessibilityNodeInfo>()
        while (queue.isNotEmpty() && visited < 120) {
            val cur = queue.removeFirst()
            visited++
            val label = (cur.text?.toString() ?: cur.contentDescription?.toString() ?: "")
                .trim()
                .lowercase()
            val isForceLabel = label == "force stop" ||
                label == "forțare oprire" ||
                label == "oprește forțat" ||
                (isConfirmStep && (label == "ok" || label == "stop"))
            if (isForceLabel && cur.isVisibleToUser) {
                val clickable = when {
                    cur.isClickable -> cur
                    cur.parent?.isClickable == true -> cur.parent
                    cur.parent?.parent?.isClickable == true -> cur.parent.parent
                    else -> null
                }
                if (clickable != null) {
                    matches.add(clickable)
                }
            }
            for (i in 0 until cur.childCount) {
                cur.getChild(i)?.let { queue.addLast(it) }
            }
        }
        // On confirm step, if both background App Info and foreground dialog have "Force stop",
        // prefer a Button class or the last match (dialog/sheet sits above the App Info bar).
        return if (isConfirmStep) {
            matches.lastOrNull { it.className?.toString()?.endsWith("Button") == true }
                ?: matches.lastOrNull()
        } else {
            matches.firstOrNull()
        }
    }

    private fun finishForceStop(reason: String) {
        val targetPkg = forceStoppingPkg
        forceStoppingPkg = null
        forceStopButtonClicked = false
        forceStopTimeoutRunnable?.let { mainHandler.removeCallbacks(it) }
        if (targetPkg != null) {
            killBackgroundApp(targetPkg)
            mainHandler.postDelayed({ killBackgroundApp(targetPkg) }, 400L)
        }
        if (sweepModeActive) {
            processNextForceStopInQueue()
        } else {
            showBlockedOverlay(reason)
        }
    }

    private fun stopMediaPlayback() {
        val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
        runCatching {
            val now = SystemClock.uptimeMillis()
            am.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_MEDIA_PAUSE, 0))
            am.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_MEDIA_PAUSE, 0))
            am.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_MEDIA_STOP, 0))
            am.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_MEDIA_STOP, 0))
        }
        runCatching {
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setOnAudioFocusChangeListener { }
                .build()
            am.requestAudioFocus(req)
            mainHandler.postDelayed({ runCatching { am.abandonAudioFocusRequest(req) } }, 900L)
        }
    }

    private fun killBackgroundApp(pkg: String) {
        runCatching {
            val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
            am?.killBackgroundProcesses(pkg)
        }
    }

    private fun showBlockedOverlay(reason: String) {
        val intent = Intent(this, BlockedOverlayActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            putExtra(BlockedOverlayActivity.EXTRA_REASON, reason)
        }
        runCatching { startActivity(intent) }
    }

    private fun enforceAppBlock(reason: String) {
        val now = System.currentTimeMillis()
        if (now - lastBlockTs < 650L) return
        lastBlockTs = now
        showBlockedOverlay(reason)
    }
}

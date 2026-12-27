package com.control.app.ui

import android.app.AlertDialog
import android.app.TimePickerDialog
import android.content.Intent
import android.content.pm.ResolveInfo
import android.content.res.ColorStateList
import android.graphics.drawable.Drawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.util.LruCache
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.control.app.NativeEngine
import com.control.app.R
import com.control.app.accessibility.ControlAccessibilityService
import com.control.app.admin.DeviceOwnerController
import com.control.app.net.RemoteListFetcher
import com.control.app.service.ControlWatchdogService
import com.control.app.vpn.ControlVpnService
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private data class AppEntry(
        val label: String,
        val packageName: String,
        val resolveInfo: ResolveInfo,
    )

    private val selectedPackages = linkedSetOf<String>()
    private val selectedSchedulePackages = linkedSetOf<String>()
    private val packageLabels = mutableMapOf<String, String>()
    private val iconCache = LruCache<String, Drawable>(80)
    private val bgExecutor = Executors.newSingleThreadExecutor()
    private var selectedScheduleDays: Int = 0b0001_1111 // Mon-Fri default
    private var scheduleStartMinute: Int = 9 * 60 // 09:00
    private var scheduleEndMinute: Int = 17 * 60 // 17:00
    private var activeLockId: String? = null
    private var activeScheduleId: String? = null
    private var lastSchedulesFingerprint: String = ""
    private var lastRemoteListsFingerprint: String = ""
    private var cachedState: JSONObject? = null
    private var stateRefreshCounter: Int = 0
    private val uiHandler = Handler(Looper.getMainLooper())

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startLocalVpn()
        } else {
            toast("VPN permission denied — DNS/DoH filter inactive")
        }
    }

    private val refreshRunnable = object : Runnable {
        override fun run() {
            refreshUi(forceStateReload = (stateRefreshCounter % 5 == 0))
            stateRefreshCounter++
            uiHandler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        NativeEngine.ensureInitialized(this)
        ControlWatchdogService.start(this)

        findViewById<TextView>(R.id.tvSubtitle).setOnClickListener {
            openPrivacyPolicy()
        }
        findViewById<Button>(R.id.btnOpenAccessibility).setOnClickListener {
            showAccessibilityProminentDisclosure()
        }
        findViewById<Button>(R.id.btnEnableVpn).setOnClickListener {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                startLocalVpn()
            }
        }
        findViewById<Button>(R.id.btnRelinquishDeviceOwner).setOnClickListener {
            confirmRelinquishDeviceOwner()
        }
        findViewById<Button>(R.id.btnPickApps).setOnClickListener {
            openSearchableAppPicker(selectedPackages) { updateSelectedAppsLabel() }
        }
        findViewById<Button>(R.id.btnStartLock).setOnClickListener {
            startInstantLock()
        }
        setupScheduleControls()
        findViewById<Button>(R.id.btnExtend1h).setOnClickListener {
            val id = activeLockId ?: return@setOnClickListener
            val cmd = JSONObject()
                .put("cmd", "extend_instant_lock")
                .put("id", id)
                .put("add_minutes", 60)
                .toString()
            handleCmdResult(NativeEngine.applyCommand(this, cmd), "Extended lock by +1h")
        }
        findViewById<Button>(R.id.btnPromoteIndefinite).setOnClickListener {
            val id = activeLockId ?: return@setOnClickListener
            AlertDialog.Builder(this)
                .setTitle("Promote to ∞ Indefinite?")
                .setMessage(
                    "An indefinite lock NEVER expires automatically and cannot be cancelled or weakened.\n\n" +
                        "Only confirm if you are 100% sure your blocked apps & websites won't lock you out of essential tools."
                )
                .setPositiveButton("Make Indefinite") { _, _ ->
                    val cmd = JSONObject()
                        .put("cmd", "extend_instant_lock")
                        .put("id", id)
                        .put("make_indefinite", true)
                        .toString()
                    handleCmdResult(NativeEngine.applyCommand(this, cmd), "Promoted to ∞ Indefinite")
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
        findViewById<Button>(R.id.btnAddLockedTargets).setOnClickListener {
            addWordsOrLinksToActiveLock()
        }
        findViewById<Button>(R.id.btnAddException).setOnClickListener {
            val et = findViewById<EditText>(R.id.etExceptionWord)
            val word = et.text.toString().trim()
            if (word.isEmpty()) return@setOnClickListener
            val cmd = JSONObject()
                .put("cmd", "add_keyword_exception")
                .put("word", word)
                .toString()
            val res = NativeEngine.applyCommand(this, cmd)
            if (handleCmdResult(res, "Added exception '$word'")) {
                et.setText("")
            }
        }
        findViewById<Button>(R.id.btnAddRemoteList).setOnClickListener {
            subscribeAndFetchRemoteList()
        }

        refreshUi(forceStateReload = true)
    }

    override fun onResume() {
        super.onResume()
        stateRefreshCounter = 0
        uiHandler.post(refreshRunnable)
    }

    override fun onPause() {
        uiHandler.removeCallbacks(refreshRunnable)
        super.onPause()
    }

    override fun onDestroy() {
        runCatching { bgExecutor.shutdownNow() }
        super.onDestroy()
    }

    private fun openPrivacyPolicy() {
        val intent = Intent(
            Intent.ACTION_VIEW,
            Uri.parse("https://github.com/KnightL1ght/Control/blob/main/PRIVACY.md"),
        )
        runCatching { startActivity(intent) }
    }

    private fun confirmRelinquishDeviceOwner() {
        AlertDialog.Builder(this)
            .setTitle("Relinquish Device Owner?")
            .setMessage(
                "This clears Control's Device Owner privilege so you can uninstall Control normally. " +
                    "Only allowed while no lockout is active."
            )
            .setPositiveButton("Relinquish") { _, _ ->
                val ok = DeviceOwnerController.relinquishDeviceOwner(this)
                if (ok) {
                    toast("Device Owner relinquished — you can now uninstall Control")
                } else {
                    toast("Denied: cannot relinquish while locked")
                }
                refreshUi(forceStateReload = true)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    /**
     * Google Play Accessibility API Policy requires a clear Prominent Disclosure before
     * sending the user to Android Accessibility Settings.
     */
    private fun showAccessibilityProminentDisclosure() {
        val msg = "Control uses Android's AccessibilityService API exclusively to:\n\n" +
            "• Detect when a user-blocked app is opened so Control can stop it and return you to Home.\n" +
            "• Read the active browser address bar URL/title to enforce your blocked websites, keywords, and keyword exceptions.\n" +
            "• Prevent disabling Control in Android Settings while an active lockout timer is running.\n\n" +
            "100% On-Device Privacy: Control never collects, logs, sells, or transmits your browsing history, screen content, or app usage off your device."

        AlertDialog.Builder(this)
            .setTitle("Accessibility Service Disclosure")
            .setMessage(msg)
            .setPositiveButton("Accept & Open Settings") { _, _ ->
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            }
            .setNeutralButton("Privacy Policy") { _, _ ->
                openPrivacyPolicy()
            }
            .setNegativeButton("Decline", null)
            .show()
    }

    private fun startLocalVpn() {
        val intent = Intent(this, ControlVpnService::class.java).apply {
            action = ControlVpnService.ACTION_START
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
        }
        toast("Local DNS/SNI VPN Filter started")
    }

    private fun splitTargetEntries(raw: String): List<String> =
        raw.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }

    private fun addWordsOrLinksToActiveLock() {
        val et = findViewById<EditText>(R.id.etAddLockedTargets)
        val entries = splitTargetEntries(et.text.toString())
        if (entries.isEmpty()) {
            toast("Enter at least one word or link to block")
            return
        }
        val lockId = activeLockId
        val schedId = activeScheduleId
        val cmd = when {
            lockId != null -> JSONObject()
                .put("cmd", "tighten_instant_lock")
                .put("id", lockId)
                .put("domains", JSONArray(entries))
                .toString()
            schedId != null -> JSONObject()
                .put("cmd", "tighten_schedule")
                .put("id", schedId)
                .put("domains", JSONArray(entries))
                .toString()
            else -> {
                toast("No active lockout to tighten")
                return
            }
        }
        if (handleCmdResult(NativeEngine.applyCommand(this, cmd), "Added to active lockout (cannot be deleted while locked)")) {
            et.setText("")
        }
    }

    private fun openAddToScheduleDialog(scheduleId: String, scheduleName: String) {
        val density = resources.displayMetrics.density
        val pad = (16 * density).toInt()
        val input = EditText(this).apply {
            hint = "Words or links (comma-separated, e.g. x.com, shorts)"
            setSingleLine(false)
        }
        val wrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, pad / 2)
            addView(input)
        }
        AlertDialog.Builder(this)
            .setTitle("Add to '$scheduleName'")
            .setMessage("New words and links take effect immediately and cannot be deleted while locked.")
            .setView(wrap)
            .setPositiveButton("Add") { _, _ ->
                val entries = splitTargetEntries(input.text.toString())
                if (entries.isEmpty()) {
                    toast("Enter at least one word or link")
                    return@setPositiveButton
                }
                val cmd = JSONObject()
                    .put("cmd", "tighten_schedule")
                    .put("id", scheduleId)
                    .put("domains", JSONArray(entries))
                    .toString()
                handleCmdResult(NativeEngine.applyCommand(this, cmd), "Added to '$scheduleName'")
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun startInstantLock() {
        val mins = findViewById<EditText>(R.id.etMinutes).text.toString().trim().toLongOrNull() ?: 0L
        if (mins < 1L) {
            toast("Enter at least 1 minute (timer-first safety)")
            return
        }
        val rawWeb = findViewById<EditText>(R.id.etDomainsKeywords).text.toString()
        val entries = rawWeb.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        val hardcore = findViewById<CheckBox>(R.id.cbHardcore).isChecked

        val cmd = JSONObject()
            .put("cmd", "start_instant_lock")
            .put("name", "Android Lock (${mins}m)")
            .put("duration_minutes", mins)
            .put("indefinite", false)
            .put("apps", JSONArray(selectedPackages.toList()))
            .put("domains", JSONArray(entries))
            .put("keywords", JSONArray())
            .put("hardcore", hardcore)
            .toString()
        val res = NativeEngine.applyCommand(this, cmd)
        if (handleCmdResult(res, "Lockout started for ${mins}m") && selectedPackages.isNotEmpty()) {
            ControlAccessibilityService.triggerBackgroundSweep(
                packages = selectedPackages.toList(),
                returnToControl = true,
            )
        }
    }

    private fun subscribeAndFetchRemoteList() {
        val et = findViewById<EditText>(R.id.etRemoteUrl)
        val rawInput = et.text.toString().trim()
        val url = RemoteListFetcher.normalizeGithubUrl(rawInput)
        if (!url.startsWith("https://")) {
            toast("Enter a valid https:// GitHub list URL")
            return
        }
        val id = UUID.randomUUID().toString()
        // Default always_on=false so subscribing never permanently bricks the device;
        // list applies during active lockouts/schedules and requires manual diff approval.
        val sub = JSONObject()
            .put("id", id)
            .put("name", url.substringAfterLast('/').ifBlank { "Community List" })
            .put("url", url)
            .put("enabled", true)
            .put("always_on", false)
            .put("sync_interval_hours", 6)
        val cmd = JSONObject()
            .put("cmd", "upsert_remote_list")
            .put("sub", sub)
            .toString()
        val res = NativeEngine.applyCommand(this, cmd)
        if (!handleCmdResult(res, "Subscribed — fetching diff preview...")) return
        et.setText("")

        bgExecutor.execute {
            val stageRes = RemoteListFetcher.fetchAndStage(this, id, url)
            runOnUiThread {
                handleCmdResult(stageRes, "Staged update ready for review")
            }
        }
    }

    private fun showPendingDiffDialog(listObj: JSONObject) {
        val id = listObj.optString("id")
        val name = listObj.optString("name", "Community List")
        val pending = listObj.optJSONObject("pending_update") ?: return
        val addedDom = pending.optInt("added_domains_count", 0)
        val addedKw = pending.optInt("added_keywords_count", 0)
        val totalDom = pending.optInt("domain_count", 0)
        val skipped = pending.optInt("skipped_protected", 0)
        val samplesArr = pending.optJSONArray("sample_added_domains")
        val samples = mutableListOf<String>()
        if (samplesArr != null) {
            for (i in 0 until minOf(samplesArr.length(), 10)) {
                samples.add("• ${samplesArr.getString(i)}")
            }
        }
        val msg = buildString {
            append("List: $name\n")
            append("Total domains: $totalDom (+$addedDom added, +$addedKw keywords)\n")
            append("Protected OS/banking domains auto-stripped: $skipped\n")
            if (samples.isNotEmpty()) {
                append("\nSample additions:\n")
                append(samples.joinToString("\n"))
            }
        }

        AlertDialog.Builder(this)
            .setTitle("Review Pending List Update")
            .setMessage(msg)
            .setPositiveButton("Approve") { _, _ ->
                val cmd = JSONObject().put("cmd", "approve_remote_list").put("id", id).toString()
                handleCmdResult(NativeEngine.applyCommand(this, cmd), "Approved '$name'")
            }
            .setNegativeButton("Reject") { _, _ ->
                val cmd = JSONObject().put("cmd", "reject_remote_list").put("id", id).toString()
                handleCmdResult(NativeEngine.applyCommand(this, cmd), "Rejected pending update")
            }
            .setNeutralButton("Close", null)
            .show()
    }

    private fun setupScheduleControls() {
        val dayButtonIds = listOf(
            R.id.btnDayMon,
            R.id.btnDayTue,
            R.id.btnDayWed,
            R.id.btnDayThu,
            R.id.btnDayFri,
            R.id.btnDaySat,
            R.id.btnDaySun,
        )
        dayButtonIds.forEachIndexed { idx, btnId ->
            findViewById<Button>(btnId).setOnClickListener {
                selectedScheduleDays = selectedScheduleDays xor (1 shl idx)
                refreshDayButtons()
            }
        }
        refreshDayButtons()

        findViewById<Button>(R.id.btnStartTime).setOnClickListener {
            val h = scheduleStartMinute / 60
            val m = scheduleStartMinute % 60
            TimePickerDialog(this, { _, hour, minute ->
                scheduleStartMinute = hour * 60 + minute
                refreshTimeButtons()
            }, h, m, true).show()
        }
        findViewById<Button>(R.id.btnEndTime).setOnClickListener {
            val h = scheduleEndMinute / 60
            val m = scheduleEndMinute % 60
            TimePickerDialog(this, { _, hour, minute ->
                scheduleEndMinute = hour * 60 + minute
                refreshTimeButtons()
            }, h, m, true).show()
        }
        refreshTimeButtons()

        findViewById<Button>(R.id.btnPickScheduleApps).setOnClickListener {
            openSearchableAppPicker(selectedSchedulePackages) { updateSelectedScheduleAppsLabel() }
        }
        findViewById<Button>(R.id.btnSaveSchedule).setOnClickListener {
            saveSchedule()
        }
    }

    private fun refreshDayButtons() {
        val dayButtonIds = listOf(
            R.id.btnDayMon,
            R.id.btnDayTue,
            R.id.btnDayWed,
            R.id.btnDayThu,
            R.id.btnDayFri,
            R.id.btnDaySat,
            R.id.btnDaySun,
        )
        val amber = ContextCompat.getColor(this, R.color.accent_amber)
        val obsidianBg = ContextCompat.getColor(this, R.color.obsidian_bg)
        val mutedBg = ContextCompat.getColor(this, R.color.obsidian_border)
        val lightText = ContextCompat.getColor(this, R.color.alabaster_text)

        dayButtonIds.forEachIndexed { idx, btnId ->
            val btn = findViewById<Button>(btnId)
            val active = (selectedScheduleDays and (1 shl idx)) != 0
            btn.backgroundTintList = ColorStateList.valueOf(if (active) amber else mutedBg)
            btn.setTextColor(if (active) obsidianBg else lightText)
        }
    }

    private fun refreshTimeButtons() {
        val overnight = if (scheduleEndMinute < scheduleStartMinute) " (Overnight)" else ""
        findViewById<Button>(R.id.btnStartTime).text = "Start: ${formatMinute(scheduleStartMinute)}"
        findViewById<Button>(R.id.btnEndTime).text = "End: ${formatMinute(scheduleEndMinute)}$overnight"
    }

    private fun formatMinute(totalMin: Int): String {
        val h = (totalMin / 60).coerceIn(0, 23)
        val m = (totalMin % 60).coerceIn(0, 59)
        return String.format("%02d:%02d", h, m)
    }

    private fun formatCountdown(secs: Long): String {
        val s = secs.coerceAtLeast(0L)
        val h = s / 3600L
        val m = (s % 3600L) / 60L
        val rem = s % 60L
        return String.format("%02d:%02d:%02d remaining", h, m, rem)
    }

    private fun formatDaysMask(mask: Int): String {
        if (mask == 0b0111_1111) return "Every day"
        if (mask == 0b0001_1111) return "Mon–Fri"
        if (mask == 0b0110_0000) return "Sat–Sun"
        val names = listOf("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
        val picked = names.filterIndexed { idx, _ -> (mask and (1 shl idx)) != 0 }
        return if (picked.isEmpty()) "No days" else picked.joinToString(", ")
    }

    private fun saveSchedule() {
        if (selectedScheduleDays == 0) {
            toast("Select at least one day of the week")
            return
        }
        if (scheduleStartMinute == scheduleEndMinute) {
            toast("Start time and end time must be different")
            return
        }
        val name = findViewById<EditText>(R.id.etScheduleName).text.toString().trim()
            .ifBlank { "Work Hours" }
        val rawWeb = findViewById<EditText>(R.id.etScheduleDomainsKeywords).text.toString()
        val entries = rawWeb.split(',').map { it.trim() }.filter { it.isNotEmpty() }
        if (selectedSchedulePackages.isEmpty() && entries.isEmpty()) {
            toast("Pick at least one app or enter a website/keyword to block")
            return
        }
        val hardcore = findViewById<CheckBox>(R.id.cbScheduleHardcore).isChecked

        val cmd = JSONObject()
            .put("cmd", "save_schedule")
            .put("name", name)
            .put("enabled", true)
            .put("days_mask", selectedScheduleDays)
            .put("start_minute", scheduleStartMinute)
            .put("end_minute", scheduleEndMinute)
            .put("apps", JSONArray(selectedSchedulePackages.toList()))
            .put("domains", JSONArray(entries))
            .put("keywords", JSONArray())
            .put("hardcore", hardcore)
            .toString()
        val res = NativeEngine.applyCommand(this, cmd)
        if (handleCmdResult(res, "Saved schedule '$name'")) {
            lastSchedulesFingerprint = ""
            refreshUi(forceStateReload = true)
            val isLockedNow = runCatching { JSONObject(res).optBoolean("is_locked", false) }.getOrDefault(false)
            if (isLockedNow && selectedSchedulePackages.isNotEmpty()) {
                ControlAccessibilityService.triggerBackgroundSweep(
                    packages = selectedSchedulePackages.toList(),
                    returnToControl = true,
                )
            }
        }
    }

    private fun queryLaunchableApps(): List<AppEntry> {
        val pm = packageManager
        val excluded = setOf(
            packageName,
            "com.android.settings",
            "com.android.dialer",
            "com.google.android.dialer",
            "com.samsung.android.dialer",
            "com.android.phone",
            "com.android.emergency",
            "com.android.contacts",
            "com.google.android.contacts",
            "com.android.mms",
            "com.google.android.apps.messaging",
            "com.samsung.android.messaging",
        )
        val mainIntent = Intent(Intent.ACTION_MAIN, null).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val byPkg = linkedMapOf<String, AppEntry>()
        for (ri in pm.queryIntentActivities(mainIntent, 0)) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg in excluded || byPkg.containsKey(pkg)) continue
            val label = ri.loadLabel(pm)?.toString()?.trim().orEmpty().ifBlank { pkg }
            synchronized(packageLabels) { packageLabels[pkg] = label }
            byPkg[pkg] = AppEntry(label = label, packageName = pkg, resolveInfo = ri)
        }
        return byPkg.values.sortedBy { it.label.lowercase() }
    }

    private fun friendlyAppName(pkg: String): String {
        synchronized(packageLabels) { packageLabels[pkg] }?.let { return it }
        return runCatching {
            val ai = packageManager.getApplicationInfo(pkg, 0)
            val lbl = packageManager.getApplicationLabel(ai).toString().trim()
            if (lbl.isNotBlank()) {
                synchronized(packageLabels) { packageLabels[pkg] = lbl }
                lbl
            } else {
                pkg
            }
        }.getOrDefault(pkg)
    }

    private fun openSearchableAppPicker(
        targetSet: LinkedHashSet<String>,
        onUpdated: () -> Unit,
    ) {
        val density = resources.displayMetrics.density
        val iconPx = (38 * density).toInt()
        val padH = (12 * density).toInt()
        val padV = (10 * density).toInt()

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding((16 * density).toInt(), (12 * density).toInt(), (16 * density).toInt(), (8 * density).toInt())
        }
        val searchBox = EditText(this).apply {
            hint = "Search apps (e.g. YouTube, Instagram)..."
            setSingleLine(true)
        }
        val loadingLabel = TextView(this).apply {
            text = "Loading installed apps..."
            setPadding(padH, padV, padH, padV)
        }
        val listView = ListView(this).apply {
            dividerHeight = 1
        }

        val allApps = mutableListOf<AppEntry>()
        val filtered = mutableListOf<AppEntry>()
        val pm = packageManager
        val adapter = object : ArrayAdapter<AppEntry>(this, 0, filtered) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val entry = filtered[position]
                val row = (convertView as? LinearLayout) ?: LinearLayout(context).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(padH, padV, padH, padV)

                    val iv = ImageView(context).apply {
                        id = android.R.id.icon
                        layoutParams = LinearLayout.LayoutParams(iconPx, iconPx).apply {
                            marginEnd = (12 * density).toInt()
                        }
                        scaleType = ImageView.ScaleType.FIT_CENTER
                    }
                    val tv = TextView(context).apply {
                        id = android.R.id.text1
                        textSize = 15f
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    }
                    val cb = CheckBox(context).apply {
                        id = android.R.id.checkbox
                        isFocusable = false
                        isClickable = false
                    }
                    addView(iv)
                    addView(tv)
                    addView(cb)
                }

                val iv = row.findViewById<ImageView>(android.R.id.icon)
                val tv = row.findViewById<TextView>(android.R.id.text1)
                val cb = row.findViewById<CheckBox>(android.R.id.checkbox)

                var icon = iconCache.get(entry.packageName)
                if (icon == null) {
                    icon = entry.resolveInfo.loadIcon(pm)
                    if (icon != null) iconCache.put(entry.packageName, icon)
                }
                iv.setImageDrawable(icon)
                tv.text = entry.label
                cb.isChecked = targetSet.contains(entry.packageName)
                return row
            }
        }
        listView.adapter = adapter

        listView.setOnItemClickListener { _, _, pos, _ ->
            val pkg = filtered[pos].packageName
            if (targetSet.contains(pkg)) targetSet.remove(pkg) else targetSet.add(pkg)
            adapter.notifyDataSetChanged()
            onUpdated()
        }

        fun applyFilter() {
            val q = searchBox.text?.toString()?.trim()?.lowercase().orEmpty()
            filtered.clear()
            filtered.addAll(allApps.filter { q.isEmpty() || it.label.lowercase().contains(q) })
            adapter.notifyDataSetChanged()
        }

        searchBox.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                applyFilter()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        container.addView(searchBox)
        container.addView(loadingLabel)
        container.addView(listView)

        val dialog = AlertDialog.Builder(this)
            .setTitle("Select Apps to Block")
            .setView(container)
            .setPositiveButton("Done", null)
            .show()

        bgExecutor.execute {
            val loaded = queryLaunchableApps()
            runOnUiThread {
                if (!dialog.isShowing) return@runOnUiThread
                loadingLabel.visibility = View.GONE
                allApps.clear()
                allApps.addAll(loaded)
                applyFilter()
            }
        }
    }

    private fun updateSelectedAppsLabel() {
        val tv = findViewById<TextView>(R.id.tvSelectedApps)
        tv.text = if (selectedPackages.isEmpty()) {
            "No apps selected"
        } else {
            val names = selectedPackages.map { friendlyAppName(it) }
            "Selected (${names.size}): ${names.joinToString(", ")}"
        }
    }

    private fun updateSelectedScheduleAppsLabel() {
        val tv = findViewById<TextView>(R.id.tvSelectedScheduleApps)
        tv.text = if (selectedSchedulePackages.isEmpty()) {
            "No apps selected"
        } else {
            val names = selectedSchedulePackages.map { friendlyAppName(it) }
            "Selected (${names.size}): ${names.joinToString(", ")}"
        }
    }

    private fun refreshUi(forceStateReload: Boolean = false) {
        val status = runCatching { JSONObject(NativeEngine.statusJson(this)) }.getOrNull() ?: return
        if (forceStateReload || cachedState == null) {
            cachedState = runCatching { JSONObject(NativeEngine.stateJson(this)) }.getOrNull()
        }
        val state = cachedState

        val locked = status.optBoolean("is_locked", false)
        val hasIndefinite = status.optBoolean("has_indefinite_lock", false)
        val maxRemSecs = status.optLong("max_remaining_secs", 0L)

        val tvStatus = findViewById<TextView>(R.id.tvLockStatus)
        val tvCountdown = findViewById<TextView>(R.id.tvCountdown)
        val tvDetails = findViewById<TextView>(R.id.tvLockDetails)
        val llActions = findViewById<LinearLayout>(R.id.llActiveActions)

        tvStatus.text = if (locked) "LOCKED • IMMUTABLE" else "UNLOCKED"
        tvStatus.setTextColor(
            ContextCompat.getColor(this, if (locked) R.color.danger_red else R.color.ok_green)
        )

        if (locked) {
            tvCountdown.visibility = View.VISIBLE
            tvCountdown.text = when {
                hasIndefinite -> "∞ Indefinite"
                maxRemSecs > 0L -> formatCountdown(maxRemSecs)
                else -> "Scheduled Lock Active"
            }
        } else {
            tvCountdown.visibility = View.GONE
        }

        val locks = status.optJSONArray("instant_locks")
        activeLockId = if (locks != null && locks.length() > 0) {
            locks.getJSONObject(0).optString("id")
        } else {
            null
        }
        val activeScheds = status.optJSONArray("active_schedule_ids")
        activeScheduleId = if (activeScheds != null && activeScheds.length() > 0) {
            activeScheds.optString(0).ifBlank { null }
        } else {
            null
        }
        llActions.visibility = if (locked && activeLockId != null) View.VISIBLE else View.GONE
        findViewById<LinearLayout>(R.id.llAddLockedTargets).visibility =
            if (locked && (activeLockId != null || activeScheduleId != null)) View.VISIBLE else View.GONE

        val domCount = status.optInt("blocked_domains_count", 0)
        val kwCount = status.optInt("blocked_keywords_count", 0)
        val appCount = status.optJSONArray("blocked_apps")?.length() ?: 0
        val activeNamesArr = status.optJSONArray("active_lock_names")
        val activeNames = mutableListOf<String>()
        if (activeNamesArr != null) {
            for (i in 0 until activeNamesArr.length()) activeNames.add(activeNamesArr.getString(i))
        }
        val previewItems = mutableListOf<String>()
        status.optJSONArray("blocked_domains_preview")?.let { arr ->
            for (i in 0 until minOf(arr.length(), 6)) previewItems.add(arr.getString(i))
        }
        status.optJSONArray("blocked_keywords_preview")?.let { arr ->
            for (i in 0 until minOf(arr.length(), 6)) previewItems.add("kw:${arr.getString(i)}")
        }
        tvDetails.text = if (locked) {
            val prefix = if (activeNames.isNotEmpty()) "Active: ${activeNames.joinToString(", ")}\n" else ""
            val previewLine = if (previewItems.isNotEmpty()) {
                val suffix = if (domCount + kwCount > previewItems.size) " …" else ""
                "\nRules: ${previewItems.joinToString(", ")}$suffix"
            } else {
                ""
            }
            "${prefix}Blocking $appCount apps, $domCount domains, $kwCount keywords.$previewLine"
        } else {
            "No active lockout. Rules and schedules can be configured."
        }

        renderSchedules(state?.optJSONArray("schedules"), activeNames.toSet(), locked)

        // Health pillars & Device Owner relinquish button
        val isDpc = DeviceOwnerController.isDeviceOwner(this)
        val dpc = if (isDpc) "Active (Anti-Uninstall)" else "Not Provisioned (optional ADB)"
        val acc = if (ControlAccessibilityService.isRunning) "Active" else "Disabled"
        val vpn = if (ControlVpnService.isRunning) "Active (DNS/SNI)" else "Stopped"
        findViewById<TextView>(R.id.tvHealth).text =
            "Device Owner: $dpc\nAccessibility Guard: $acc\nLocal VPN Filter: $vpn"
        findViewById<Button>(R.id.btnRelinquishDeviceOwner).visibility =
            if (isDpc && !locked) View.VISIBLE else View.GONE

        // Exceptions (disable add while locked)
        findViewById<EditText>(R.id.etExceptionWord).isEnabled = !locked
        findViewById<Button>(R.id.btnAddException).isEnabled = !locked
        val exArr = status.optJSONArray("keyword_exceptions")
        val exList = mutableListOf<String>()
        if (exArr != null) {
            for (i in 0 until exArr.length()) exList.add(exArr.getString(i))
        }
        findViewById<TextView>(R.id.tvExceptionsList).text =
            if (exList.isEmpty()) "None" else exList.joinToString(", ")

        // Staged remote lists
        renderRemoteLists(state?.optJSONArray("remote_lists"), locked)
    }

    private fun renderRemoteLists(remoteArr: JSONArray?, locked: Boolean) {
        val fp = "${remoteArr?.toString().orEmpty()}|$locked"
        if (fp == lastRemoteListsFingerprint) return
        lastRemoteListsFingerprint = fp

        val container = findViewById<LinearLayout>(R.id.llRemoteLists)
        container.removeAllViews()
        if (remoteArr == null || remoteArr.length() == 0) {
            val empty = TextView(this).apply {
                text = "No community lists subscribed."
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.muted_text))
                textSize = 12f
            }
            container.addView(empty)
            return
        }

        for (i in 0 until remoteArr.length()) {
            val r = remoteArr.getJSONObject(i)
            val id = r.optString("id")
            val name = r.optString("name", "Community List")
            val url = r.optString("url", "")
            val etag = r.optString("etag", "").ifBlank { null }
            val domCount = r.optInt("domain_count", 0)
            val pending = r.optJSONObject("pending_update")

            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(ContextCompat.getColor(this@MainActivity, R.color.obsidian_bg))
                setPadding(24, 18, 24, 18)
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                )
                lp.topMargin = 14
                layoutParams = lp
            }

            val badge = if (pending != null) " [PENDING REVIEW]" else if (domCount > 0) " [ACTIVE]" else " [EMPTY]"
            val info = TextView(this).apply {
                text = "$name$badge\n$domCount domains"
                setTextColor(
                    ContextCompat.getColor(
                        this@MainActivity,
                        if (pending != null) R.color.accent_amber else R.color.alabaster_text,
                    )
                )
                textSize = 12f
            }
            card.addView(info)

            val btnRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                )
                lp.topMargin = 8
                layoutParams = lp
            }

            if (pending != null) {
                val reviewBtn = Button(this).apply {
                    text = "Review"
                    setOnClickListener { showPendingDiffDialog(r) }
                }
                btnRow.addView(reviewBtn)
            }

            val syncBtn = Button(this).apply {
                text = "Sync"
                setOnClickListener {
                    toast("Syncing '$name'...")
                    bgExecutor.execute {
                        val stageRes = RemoteListFetcher.fetchAndStage(this@MainActivity, id, url, etag)
                        runOnUiThread {
                            handleCmdResult(stageRes, "Synced '$name'")
                        }
                    }
                }
            }
            btnRow.addView(syncBtn)

            if (!locked) {
                val delBtn = Button(this).apply {
                    text = "Delete"
                    setOnClickListener {
                        val cmd = JSONObject().put("cmd", "delete_remote_list").put("id", id).toString()
                        handleCmdResult(NativeEngine.applyCommand(this@MainActivity, cmd), "Deleted '$name'")
                    }
                }
                btnRow.addView(delBtn)
            }

            card.addView(btnRow)
            container.addView(card)
        }
    }

    private fun renderSchedules(schedules: JSONArray?, activeNames: Set<String>, locked: Boolean) {
        val fp = "${schedules?.toString().orEmpty()}|${activeNames.joinToString(",")}|$locked"
        if (fp == lastSchedulesFingerprint) return
        lastSchedulesFingerprint = fp

        val container = findViewById<LinearLayout>(R.id.llSchedulesList)
        container.removeAllViews()
        if (schedules == null || schedules.length() == 0) {
            val empty = TextView(this).apply {
                text = "No schedules yet."
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.muted_text))
                textSize = 12f
            }
            container.addView(empty)
            return
        }

        for (i in 0 until schedules.length()) {
            val s = schedules.getJSONObject(i)
            val id = s.optString("id")
            val name = s.optString("name", "Schedule")
            val days = s.optInt("days", 0)
            val wins = s.optJSONArray("windows")
            val winText = if (s.optBoolean("all_day", false)) {
                "All day"
            } else if (wins != null && wins.length() > 0) {
                val w = wins.getJSONObject(0)
                val sm = w.optInt("start_minute")
                val em = w.optInt("end_minute")
                val ov = if (em < sm) " • Overnight" else ""
                "${formatMinute(sm)} – ${formatMinute(em)}$ov"
            } else {
                "24/7"
            }
            val appsC = s.optJSONArray("apps")?.length() ?: 0
            val domArr = s.optJSONArray("domains")
            val kwArr = s.optJSONArray("keywords")
            val domC = domArr?.length() ?: 0
            val kwC = kwArr?.length() ?: 0
            val ruleSamples = mutableListOf<String>()
            if (domArr != null) {
                for (j in 0 until minOf(domArr.length(), 4)) {
                    domArr.optJSONObject(j)?.optString("domain")?.takeIf { it.isNotBlank() }?.let { ruleSamples.add(it) }
                }
            }
            if (kwArr != null) {
                for (j in 0 until minOf(kwArr.length(), 4)) {
                    kwArr.optJSONObject(j)?.optString("keyword")?.takeIf { it.isNotBlank() }?.let { ruleSamples.add("kw:$it") }
                }
            }
            val sampleLine = if (ruleSamples.isNotEmpty()) {
                val more = if (domC + kwC > ruleSamples.size) " …" else ""
                "\n${ruleSamples.joinToString(", ")}$more"
            } else {
                ""
            }
            val isActiveNow = activeNames.contains(name)

            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(ContextCompat.getColor(this@MainActivity, R.color.obsidian_bg))
                setPadding(24, 18, 24, 18)
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                )
                lp.topMargin = 14
                layoutParams = lp
            }

            val info = TextView(this).apply {
                val badge = if (isActiveNow) " [ACTIVE NOW]" else " [SCHEDULED]"
                text = "$name$badge\n${formatDaysMask(days)} • $winText\n$appsC apps, $domC sites, $kwC keywords$sampleLine"
                setTextColor(
                    ContextCompat.getColor(
                        this@MainActivity,
                        if (isActiveNow) R.color.danger_red else R.color.alabaster_text,
                    )
                )
                textSize = 12f
            }
            card.addView(info)

            val actionsRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                )
                lp.topMargin = 8
                layoutParams = lp
            }

            val addBtn = Button(this).apply {
                text = "+ Add"
                isEnabled = true
                setOnClickListener {
                    openAddToScheduleDialog(id, name)
                }
            }
            actionsRow.addView(addBtn)

            val delBtn = Button(this).apply {
                text = if (locked || isActiveNow) "Locked" else "Delete"
                isEnabled = !locked && !isActiveNow
                setOnClickListener {
                    val cmd = JSONObject()
                        .put("cmd", "delete_schedule")
                        .put("id", id)
                        .toString()
                    if (handleCmdResult(NativeEngine.applyCommand(this@MainActivity, cmd), "Deleted '$name'")) {
                        lastSchedulesFingerprint = ""
                        refreshUi(forceStateReload = true)
                    }
                }
            }
            actionsRow.addView(delBtn)

            card.addView(actionsRow)
            container.addView(card)
        }
    }

    private fun handleCmdResult(jsonStr: String, okMsg: String): Boolean {
        val obj = runCatching { JSONObject(jsonStr) }.getOrNull()
        val ok = obj?.optBoolean("ok", false) == true
        if (ok) {
            toast(okMsg)
            lastSchedulesFingerprint = ""
            lastRemoteListsFingerprint = ""
            refreshUi(forceStateReload = true)
        } else {
            toast(obj?.optString("error").orEmpty().ifBlank { "Action denied" })
        }
        return ok
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}

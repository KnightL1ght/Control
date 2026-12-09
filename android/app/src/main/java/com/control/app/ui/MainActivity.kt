package com.control.app.ui

import android.app.AlertDialog
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ArrayAdapter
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

class MainActivity : AppCompatActivity() {

    private val selectedPackages = linkedSetOf<String>()
    private var activeLockId: String? = null
    private var pendingListId: String? = null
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
            refreshUi()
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
        findViewById<Button>(R.id.btnPickApps).setOnClickListener {
            openSearchableAppPicker()
        }
        findViewById<Button>(R.id.btnStartLock).setOnClickListener {
            startInstantLock()
        }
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
            val cmd = JSONObject()
                .put("cmd", "extend_instant_lock")
                .put("id", id)
                .put("make_indefinite", true)
                .toString()
            handleCmdResult(NativeEngine.applyCommand(this, cmd), "Promoted to ∞ Indefinite")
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
        findViewById<Button>(R.id.btnApprovePending).setOnClickListener {
            val id = pendingListId ?: return@setOnClickListener
            val cmd = JSONObject()
                .put("cmd", "approve_remote_list")
                .put("id", id)
                .toString()
            handleCmdResult(NativeEngine.applyCommand(this, cmd), "Approved pending community list")
        }

        refreshUi()
    }

    override fun onResume() {
        super.onResume()
        uiHandler.post(refreshRunnable)
    }

    override fun onPause() {
        uiHandler.removeCallbacks(refreshRunnable)
        super.onPause()
    }

    private fun openPrivacyPolicy() {
        val intent = Intent(
            Intent.ACTION_VIEW,
            Uri.parse("https://github.com/KnightL1ght/Control/blob/main/PRIVACY.md"),
        )
        runCatching { startActivity(intent) }
    }

    /**
     * Google Play Accessibility API Policy requires a clear Prominent Disclosure before
     * sending the user to Android Accessibility Settings.
     */
    private fun showAccessibilityProminentDisclosure() {
        val msg = "Control uses Android's AccessibilityService API exclusively to:\n\n" +
            "• Detect when a user-blocked app is opened so Control can return you to Home.\n" +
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
        startService(intent)
        toast("Local DNS/SNI VPN Filter started")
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
        handleCmdResult(NativeEngine.applyCommand(this, cmd), "Lockout started for ${mins}m")
    }

    private fun subscribeAndFetchRemoteList() {
        val et = findViewById<EditText>(R.id.etRemoteUrl)
        val url = et.text.toString().trim()
        if (!url.startsWith("https://")) {
            toast("Enter a valid https:// GitHub list URL")
            return
        }
        val id = UUID.randomUUID().toString()
        val sub = JSONObject()
            .put("id", id)
            .put("name", url.substringAfterLast('/').ifBlank { "Community List" })
            .put("url", url)
            .put("enabled", true)
            .put("always_on", true)
            .put("sync_interval_hours", 6)
        val cmd = JSONObject()
            .put("cmd", "upsert_remote_list")
            .put("sub", sub)
            .toString()
        val res = NativeEngine.applyCommand(this, cmd)
        if (!handleCmdResult(res, "Subscribed — fetching diff preview...")) return
        et.setText("")

        Thread {
            val stageRes = RemoteListFetcher.fetchAndStage(this, id, url)
            runOnUiThread {
                handleCmdResult(stageRes, "Staged update ready for manual approval")
            }
        }.start()
    }

    private fun openSearchableAppPicker() {
        val pm = packageManager
        val installed = pm.getInstalledApplications(0)
            .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != packageName }
            .map { "${pm.getApplicationLabel(it)} (${it.packageName})" to it.packageName }
            .sortedBy { it.first.lowercase() }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 24, 32, 12)
        }
        val searchBox = EditText(this).apply { hint = "Search installed apps..." }
        val listView = ListView(this).apply { choiceMode = ListView.CHOICE_MODE_MULTIPLE }

        var filtered = installed.toMutableList()
        val adapter = ArrayAdapter(
            this,
            android.R.layout.simple_list_item_multiple_choice,
            filtered.map { it.first }.toMutableList(),
        )
        listView.adapter = adapter

        fun syncChecks() {
            for (i in filtered.indices) {
                listView.setItemChecked(i, selectedPackages.contains(filtered[i].second))
            }
        }
        syncChecks()

        listView.setOnItemClickListener { _, _, pos, _ ->
            val pkg = filtered[pos].second
            if (listView.isItemChecked(pos)) selectedPackages.add(pkg) else selectedPackages.remove(pkg)
            updateSelectedAppsLabel()
        }

        searchBox.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                val q = s?.toString()?.trim()?.lowercase().orEmpty()
                filtered = installed.filter {
                    q.isEmpty() || it.first.lowercase().contains(q)
                }.toMutableList()
                adapter.clear()
                adapter.addAll(filtered.map { it.first })
                adapter.notifyDataSetChanged()
                syncChecks()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        container.addView(searchBox)
        container.addView(listView)

        AlertDialog.Builder(this)
            .setTitle("Select Apps to Block")
            .setView(container)
            .setPositiveButton("Done", null)
            .show()
    }

    private fun updateSelectedAppsLabel() {
        val tv = findViewById<TextView>(R.id.tvSelectedApps)
        tv.text = if (selectedPackages.isEmpty()) {
            "No apps selected"
        } else {
            "Selected (${selectedPackages.size}): ${selectedPackages.joinToString(", ")}"
        }
    }

    private fun refreshUi() {
        val status = runCatching { JSONObject(NativeEngine.statusJson(this)) }.getOrNull() ?: return
        val state = runCatching { JSONObject(NativeEngine.stateJson(this)) }.getOrNull()

        val locked = status.optBoolean("is_locked", false)
        val tvStatus = findViewById<TextView>(R.id.tvLockStatus)
        val tvDetails = findViewById<TextView>(R.id.tvLockDetails)
        val llActions = findViewById<LinearLayout>(R.id.llActiveActions)

        tvStatus.text = if (locked) "LOCKED • IMMUTABLE" else "UNLOCKED"
        tvStatus.setTextColor(
            ContextCompat.getColor(this, if (locked) R.color.danger_red else R.color.ok_green)
        )

        val locks = status.optJSONArray("instant_locks")
        activeLockId = if (locks != null && locks.length() > 0) {
            locks.getJSONObject(0).optString("id")
        } else {
            null
        }
        llActions.visibility = if (locked && activeLockId != null) View.VISIBLE else View.GONE

        val domCount = status.optInt("blocked_domains_count", 0)
        val kwCount = status.optInt("blocked_keywords_count", 0)
        val appCount = status.optJSONArray("blocked_apps")?.length() ?: 0
        tvDetails.text = if (locked) {
            "Blocking $appCount apps, $domCount domains, $kwCount keywords."
        } else {
            "No active lockout. Rules and exceptions can be configured."
        }

        // Health pillars
        val dpc = if (DeviceOwnerController.isDeviceOwner(this)) "Active (Anti-Uninstall)" else "Not Provisioned (run ADB script)"
        val acc = if (ControlAccessibilityService.isRunning) "Active" else "Disabled"
        val vpn = if (ControlVpnService.isRunning) "Active (DNS/SNI)" else "Stopped"
        findViewById<TextView>(R.id.tvHealth).text =
            "Device Owner: $dpc\nAccessibility Guard: $acc\nLocal VPN Filter: $vpn"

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
        pendingListId = null
        val remoteArr = state?.optJSONArray("remote_lists")
        val lines = mutableListOf<String>()
        if (remoteArr != null) {
            for (i in 0 until remoteArr.length()) {
                val r = remoteArr.getJSONObject(i)
                val pending = r.optJSONObject("pending_update")
                if (pending != null && pendingListId == null) {
                    pendingListId = r.optString("id")
                }
                val tag = if (pending != null) " [PENDING REVIEW]" else " [ACTIVE]"
                lines.add("• ${r.optString("name")} (${r.optInt("domain_count")} domains)$tag")
            }
        }
        findViewById<TextView>(R.id.tvRemoteLists).text =
            if (lines.isEmpty()) "No community lists subscribed." else lines.joinToString("\n")
        findViewById<Button>(R.id.btnApprovePending).visibility =
            if (pendingListId != null) View.VISIBLE else View.GONE
    }

    private fun handleCmdResult(jsonStr: String, okMsg: String): Boolean {
        val obj = runCatching { JSONObject(jsonStr) }.getOrNull()
        val ok = obj?.optBoolean("ok", false) == true
        if (ok) {
            toast(okMsg)
            refreshUi()
        } else {
            toast(obj?.optString("error").orEmpty().ifBlank { "Action denied" })
        }
        return ok
    }

    private fun toast(msg: String) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
    }
}

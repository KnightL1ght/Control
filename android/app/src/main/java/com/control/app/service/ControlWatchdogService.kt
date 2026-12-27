package com.control.app.service

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import com.control.app.NativeEngine
import com.control.app.accessibility.ControlAccessibilityService
import com.control.app.admin.DeviceOwnerController
import com.control.app.net.RemoteListFetcher
import com.control.app.vpn.ControlVpnService
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class ControlWatchdogService : Service() {

    private val running = AtomicBoolean(false)
    private var worker: Thread? = null
    private val bgPool = Executors.newSingleThreadExecutor()
    private val latestNtpUtc = AtomicLong(0L)

    companion object {
        private const val CHANNEL_ID = "control_watchdog_channel"
        private const val NOTIF_ID = 47821

        fun start(context: Context) {
            val intent = Intent(context, ControlWatchdogService::class.java)
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ensureNotificationChannel()
        val notif = buildNotification("Monitoring active lockouts")
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIF_ID, notif)
            }
        }
        if (!running.getAndSet(true)) {
            worker = Thread({ loop() }, "ControlWatchdog").apply { start() }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        running.set(false)
        worker?.interrupt()
        runCatching { bgPool.shutdownNow() }
        super.onDestroy()
    }

    private fun triggerSntpSyncAsync() {
        bgPool.execute {
            val utc = runCatching { NativeEngine.querySntpUtc() }.getOrDefault(0L)
            if (utc > 1_700_000_000L) {
                latestNtpUtc.set(utc)
            }
        }
    }

    private fun triggerDueRemoteListSyncAsync() {
        bgPool.execute {
            runCatching {
                val state = JSONObject(NativeEngine.stateJson(this))
                val lists = state.optJSONArray("remote_lists") ?: return@execute
                val nowSec = System.currentTimeMillis() / 1000L
                for (i in 0 until lists.length()) {
                    val item = lists.getJSONObject(i)
                    if (!item.optBoolean("enabled", true)) continue
                    val id = item.optString("id", "")
                    val url = item.optString("url", "")
                    if (id.isBlank() || url.isBlank()) continue
                    val intervalHrs = item.optLong("sync_interval_hours", 24L).coerceAtLeast(1L)
                    val lastSync = item.optLong("last_sync_utc", 0L)
                    if (lastSync == 0L || (nowSec - lastSync) >= intervalHrs * 3600L) {
                        val etag = item.optString("etag", "").ifBlank { null }
                        RemoteListFetcher.fetchAndStage(this, id, url, etag)
                    }
                }
            }
        }
    }

    private fun loop() {
        NativeEngine.ensureInitialized(this)
        triggerSntpSyncAsync()
        var tickCount = 0L
        while (running.get()) {
            try {
                // Re-sync SNTP off-thread every 20 minutes
                if (tickCount > 0L && tickCount % 1200L == 0L) {
                    triggerSntpSyncAsync()
                }
                // Check for due community list updates every 60 minutes (stages diff, never auto-activates)
                if (tickCount > 0L && tickCount % 3600L == 0L) {
                    triggerDueRemoteListSyncAsync()
                }

                val ntpArg = latestNtpUtc.getAndSet(0L)
                val tickStr = NativeEngine.tick(this, foregroundPkg = null, ntpUtc = ntpArg)
                val obj = JSONObject(tickStr)
                val locked = obj.optBoolean("is_locked", false)
                val hardcore = obj.optBoolean("hardcore_active", false)
                val hasDomains = obj.optBoolean("has_blocked_domains", false)
                val pkgsJson = obj.optJSONArray("blocked_packages")
                val blockedPkgs = mutableListOf<String>()
                if (pkgsJson != null) {
                    for (i in 0 until pkgsJson.length()) {
                        blockedPkgs.add(pkgsJson.getString(i))
                    }
                }

                DeviceOwnerController.syncPolicy(
                    context = this,
                    isLocked = locked,
                    hardcore = hardcore,
                    blockedPackages = blockedPkgs,
                    enableAlwaysOnVpn = hasDomains,
                )

                if (locked && blockedPkgs.isNotEmpty()) {
                    // Sweep any already-open / background-running blocked apps (silent for background apps)
                    ControlAccessibilityService.triggerBackgroundSweep(
                        packages = blockedPkgs,
                        returnToControl = false,
                    )
                    // Periodically re-kill background processes every 5s so apps cannot respawn
                    if (tickCount % 5L == 0L) {
                        val am = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                        for (pkg in blockedPkgs) {
                            runCatching { am?.killBackgroundProcesses(pkg) }
                        }
                    }
                } else if (!locked) {
                    ControlAccessibilityService.resetEnforcedPackages()
                }

                // Start/stop local DNS VPN cleanly with lock state
                if (locked && hasDomains && !ControlVpnService.isRunning) {
                    if (DeviceOwnerController.isDeviceOwner(this) || VpnService.prepare(this) == null) {
                        val vpnIntent = Intent(this, ControlVpnService::class.java).apply {
                            action = ControlVpnService.ACTION_START
                        }
                        runCatching {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                startForegroundService(vpnIntent)
                            } else {
                                startService(vpnIntent)
                            }
                        }
                    }
                } else if ((!locked || !hasDomains) && ControlVpnService.isRunning) {
                    val stopIntent = Intent(this, ControlVpnService::class.java).apply {
                        action = ControlVpnService.ACTION_STOP
                    }
                    runCatching { startService(stopIntent) }
                }
                tickCount++
            } catch (_: Exception) {
                // Never crash watchdog loop
            }

            try {
                Thread.sleep(1000L)
            } catch (_: InterruptedException) {
                break
            }
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Control Lockout Guard",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle("Control")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }
}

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
import com.control.app.vpn.ControlVpnService
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean

class ControlWatchdogService : Service() {

    private val running = AtomicBoolean(false)
    private var worker: Thread? = null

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
        super.onDestroy()
    }

    private fun loop() {
        NativeEngine.ensureInitialized(this)
        var tickCount = 0L
        while (running.get()) {
            try {
                val tickStr = NativeEngine.tick(this)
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
                    // Sweep any already-open / background-running blocked apps (e.g. YouTube)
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

                if (locked && hasDomains && !ControlVpnService.isRunning) {
                    // Only auto-start VPN if permission was already granted or Device Owner is active
                    if (DeviceOwnerController.isDeviceOwner(this) || VpnService.prepare(this) == null) {
                        val vpnIntent = Intent(this, ControlVpnService::class.java).apply {
                            action = ControlVpnService.ACTION_START
                        }
                        runCatching { startService(vpnIntent) }
                    }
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

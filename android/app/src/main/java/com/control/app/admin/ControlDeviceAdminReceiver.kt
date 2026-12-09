package com.control.app.admin

import android.app.admin.DeviceAdminReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.Toast
import com.control.app.NativeEngine
import org.json.JSONObject

class ControlDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(context: Context, intent: Intent) {
        Toast.makeText(context, "Control Device Admin enabled", Toast.LENGTH_SHORT).show()
    }

    override fun onDisableRequested(context: Context, intent: Intent): CharSequence {
        val locked = runCatching {
            JSONObject(NativeEngine.statusJson(context)).optBoolean("is_locked", false)
        }.getOrDefault(false)
        return if (locked) {
            "LOCKED_IMMUTABLE: Control has an active lockout and cannot be deactivated until the timer expires."
        } else {
            "Control is currently unlocked. Disabling Device Admin will remove anti-uninstall protection."
        }
    }

    companion object {
        fun componentName(context: Context): ComponentName =
            ComponentName(context.applicationContext, ControlDeviceAdminReceiver::class.java)
    }
}

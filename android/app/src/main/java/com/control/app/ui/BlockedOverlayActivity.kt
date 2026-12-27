package com.control.app.ui

import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.control.app.R

class BlockedOverlayActivity : AppCompatActivity() {
    companion object {
        const val EXTRA_REASON = "reason"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_blocked)
        updateReason(intent)

        findViewById<Button>(R.id.btnBackHome).setOnClickListener {
            val home = Intent(Intent.ACTION_MAIN).apply {
                addCategory(Intent.CATEGORY_HOME)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            startActivity(home)
            finish()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        updateReason(intent)
    }

    private fun updateReason(intent: Intent?) {
        val reason = intent?.getStringExtra(EXTRA_REASON)
            ?: "This app or page is blocked during an active Control lockout."
        findViewById<TextView>(R.id.tvBlockedReason).text = reason
    }
}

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

        val reason = intent.getStringExtra(EXTRA_REASON)
            ?: "This app or page is blocked during an active Control lockout."
        findViewById<TextView>(R.id.tvBlockedReason).text = reason

        findViewById<Button>(R.id.btnBackHome).setOnClickListener {
            val home = Intent(Intent.ACTION_MAIN).apply {
                addCategory(Intent.CATEGORY_HOME)
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            startActivity(home)
            finish()
        }
    }
}

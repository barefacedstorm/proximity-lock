package com.proximitylock.key

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * Receives USB ADB provisioning broadcast from `proximity-lock provision`.
 * Protected by android.permission.DUMP so only ADB shell can invoke it.
 */
class ProvisionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != "com.proximitylock.key.ACTION_PROVISION") return
        val secret = intent.getStringExtra("secret")?.trim()?.lowercase()
        if (secret.isNullOrEmpty()) {
            Log.e("ProvisionReceiver", "Missing 'secret' extra")
            return
        }
        val valid = runCatching {
            ProximityProtocol.parseSecret(secret)
            true
        }.getOrDefault(false)
        if (!valid) {
            Log.e("ProvisionReceiver", "Invalid 64-hex secret provided")
            return
        }

        val prefs = KeyStorePrefs(context)
        prefs.sharedSecret = secret

        val profileId = intent.getStringExtra("power_profile")
        if (!profileId.isNullOrBlank()) {
            prefs.powerProfile = PowerProfile.fromId(profileId)
        }

        val autostart = intent.getBooleanExtra("autostart", true)
        Log.i("ProvisionReceiver", "Provisioned shared secret (autostart=$autostart)")
        if (autostart) {
            BeaconService.start(context)
        }
    }
}

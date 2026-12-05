package com.proximitylock.key

import android.bluetooth.le.AdvertiseSettings
import android.content.Context

enum class PowerProfile(
    val id: String,
    val label: String,
    val advertiseMode: Int,
    val txPowerLevel: Int,
) {
    ULTRA_SAVER(
        id = "ultra_saver",
        label = "Ultra-Saver (~1 Hz, Med Tx)",
        advertiseMode = AdvertiseSettings.ADVERTISE_MODE_LOW_POWER,
        txPowerLevel = AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM,
    ),
    BALANCED(
        id = "balanced",
        label = "Balanced (~4 Hz, Med Tx)",
        advertiseMode = AdvertiseSettings.ADVERTISE_MODE_BALANCED,
        txPowerLevel = AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM,
    ),
    FAST(
        id = "fast",
        label = "Fast (~10 Hz, Med Tx)",
        advertiseMode = AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY,
        txPowerLevel = AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM,
    );

    companion object {
        fun fromId(id: String?): PowerProfile =
            entries.firstOrNull { it.id == id } ?: BALANCED
    }
}

class KeyStorePrefs(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(
        "proximity_key_prefs",
        Context.MODE_PRIVATE,
    )

    var sharedSecret: String
        get() = prefs.getString("shared_secret", "") ?: ""
        set(value) = prefs.edit().putString("shared_secret", value.trim().lowercase()).apply()

    var powerProfile: PowerProfile
        get() = PowerProfile.fromId(prefs.getString("power_profile", PowerProfile.BALANCED.id))
        set(value) = prefs.edit().putString("power_profile", value.id).apply()

    var enabled: Boolean
        get() = prefs.getBoolean("enabled", false)
        set(value) = prefs.edit().putBoolean("enabled", value).apply()

    var unlockCount: Int
        get() = prefs.getInt("unlock_count", 0)
        set(value) = prefs.edit().putInt("unlock_count", value).apply()

    fun hasValidSecret(): Boolean = runCatching {
        ProximityProtocol.parseSecret(sharedSecret)
        true
    }.getOrDefault(false)
}

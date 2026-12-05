package com.proximitylock.key

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.proximitylock.key.ProximityProtocol.toHexUpper

class MainActivity : AppCompatActivity() {

    private lateinit var prefs: KeyStorePrefs
    private lateinit var tvStatus: TextView
    private lateinit var tvIdentity: TextView
    private lateinit var tvUnlockCount: TextView
    private lateinit var btnToggle: Button
    private lateinit var rgPowerProfile: RadioGroup
    private lateinit var rbUltraSaver: RadioButton
    private lateinit var rbBalanced: RadioButton
    private lateinit var rbFast: RadioButton
    private lateinit var etSecret: EditText
    private lateinit var btnSaveSecret: Button

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        if (results.values.all { it }) {
            if (prefs.hasValidSecret()) {
                BeaconService.start(this)
            }
        } else {
            Toast.makeText(this, "Bluetooth permissions are required for ProximityKey", Toast.LENGTH_LONG).show()
        }
        refreshUi()
    }

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            refreshUi()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        prefs = KeyStorePrefs(this)

        tvStatus = findViewById(R.id.tvStatus)
        tvIdentity = findViewById(R.id.tvIdentity)
        tvUnlockCount = findViewById(R.id.tvUnlockCount)
        btnToggle = findViewById(R.id.btnToggle)
        rgPowerProfile = findViewById(R.id.rgPowerProfile)
        rbUltraSaver = findViewById(R.id.rbUltraSaver)
        rbBalanced = findViewById(R.id.rbBalanced)
        rbFast = findViewById(R.id.rbFast)
        etSecret = findViewById(R.id.etSecret)
        btnSaveSecret = findViewById(R.id.btnSaveSecret)

        when (prefs.powerProfile) {
            PowerProfile.ULTRA_SAVER -> rbUltraSaver.isChecked = true
            PowerProfile.BALANCED -> rbBalanced.isChecked = true
            PowerProfile.FAST -> rbFast.isChecked = true
        }

        rgPowerProfile.setOnCheckedChangeListener { _, checkedId ->
            val selected = when (checkedId) {
                R.id.rbBalanced -> PowerProfile.BALANCED
                R.id.rbFast -> PowerProfile.FAST
                else -> PowerProfile.ULTRA_SAVER
            }
            if (prefs.powerProfile != selected) {
                prefs.powerProfile = selected
                if (BeaconService.isRunning) {
                    val intent = Intent(this, BeaconService::class.java)
                        .setAction(BeaconService.ACTION_RESTART)
                    startService(intent)
                }
            }
        }

        btnToggle.setOnClickListener {
            if (BeaconService.isRunning) {
                BeaconService.stop(this)
            } else {
                if (!prefs.hasValidSecret()) {
                    Toast.makeText(this, "Provision or paste a 64-char hex secret first", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                if (hasRequiredPermissions()) {
                    BeaconService.start(this)
                } else {
                    requestRequiredPermissions()
                }
            }
            refreshUi()
        }

        btnSaveSecret.setOnClickListener {
            val candidate = etSecret.text.toString().trim().lowercase()
            val ok = runCatching {
                ProximityProtocol.parseSecret(candidate)
                true
            }.getOrDefault(false)
            if (!ok) {
                Toast.makeText(this, "Invalid secret: must be 64 hex characters", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            prefs.sharedSecret = candidate
            etSecret.setText("")
            Toast.makeText(this, "Shared secret saved", Toast.LENGTH_SHORT).show()
            if (BeaconService.isRunning) {
                startService(Intent(this, BeaconService::class.java).setAction(BeaconService.ACTION_RESTART))
            }
            refreshUi()
        }
    }

    override fun onResume() {
        super.onResume()
        val filter = IntentFilter(BeaconService.ACTION_STATE_CHANGED)
        ContextCompat.registerReceiver(this, stateReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        refreshUi()
    }

    override fun onPause() {
        runCatching { unregisterReceiver(stateReceiver) }
        super.onPause()
    }

    private fun requiredPermissions(): Array<String> {
        val list = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            list.add(Manifest.permission.BLUETOOTH_ADVERTISE)
            list.add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            list.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        return list.toTypedArray()
    }

    private fun hasRequiredPermissions(): Boolean =
        requiredPermissions().all {
            ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
        }

    private fun requestRequiredPermissions() {
        val perms = requiredPermissions()
        if (perms.isNotEmpty()) {
            permissionLauncher.launch(perms)
        }
    }

    private fun refreshUi() {
        tvStatus.text = "Status: ${BeaconService.statusMessage}"
        tvUnlockCount.text = "Verified unlocks: ${prefs.unlockCount}"
        btnToggle.text = if (BeaconService.isRunning) "Pause Beacon" else "Start Beacon"

        if (prefs.hasValidSecret()) {
            val secretBytes = ProximityProtocol.parseSecret(prefs.sharedSecret)
            val devId = ProximityProtocol.deriveDeviceId(secretBytes).toHexUpper()
            val fp = ProximityProtocol.secretFingerprint(secretBytes)
            tvIdentity.text = "Device ID: $devId  |  Key FP: $fp"
        } else {
            tvIdentity.text = "Device ID: —  |  Not paired yet"
        }
    }
}

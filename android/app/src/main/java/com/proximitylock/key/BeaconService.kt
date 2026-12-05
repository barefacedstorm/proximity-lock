package com.proximitylock.key

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.ParcelUuid
import android.util.Log
import androidx.core.app.NotificationCompat
import java.util.concurrent.ConcurrentHashMap

/**
 * Ultra-low-battery Foreground Service.
 *
 * - NO WakeLocks, NO periodic CPU wake timers.
 * - BLE advertising is 100% offloaded to the Bluetooth controller hardware.
 * - Phone CPU wakes for ~100ms ONLY when the locked laptop connects via GATT
 *   to perform an HMAC-SHA256 challenge-response unlock.
 */
class BeaconService : Service() {

    companion object {
        private const val TAG = "ProximityBeacon"
        private const val CHANNEL_ID = "proximity_key_channel"
        private const val NOTIF_ID = 1001

        const val ACTION_START = "com.proximitylock.key.START"
        const val ACTION_STOP = "com.proximitylock.key.STOP"
        const val ACTION_RESTART = "com.proximitylock.key.RESTART"
        const val ACTION_STATE_CHANGED = "com.proximitylock.key.STATE_CHANGED"

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var statusMessage: String = "Stopped"
            private set

        fun start(context: Context) {
            val intent = Intent(context, BeaconService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, BeaconService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }

    private lateinit var prefs: KeyStorePrefs
    private var bluetoothManager: BluetoothManager? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    private var secretBytes: ByteArray? = null

    // Per-client single-use challenge response buffer
    private val pendingResponses = ConcurrentHashMap<String, ByteArray>()

    private val btStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            when (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)) {
                BluetoothAdapter.STATE_ON -> {
                    Log.i(TAG, "Bluetooth turned ON — restarting hardware-offloaded beacon")
                    startRadio()
                }
                BluetoothAdapter.STATE_TURNING_OFF, BluetoothAdapter.STATE_OFF -> {
                    Log.i(TAG, "Bluetooth OFF — stopping radio")
                    stopRadio()
                    updateStatus("Waiting for Bluetooth...")
                }
            }
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) {
            val profile = prefs.powerProfile
            Log.i(TAG, "BLE advertising active (${profile.label})")
            updateStatus("Active • ${profile.label}")
        }

        override fun onStartFailure(errorCode: Int) {
            Log.e(TAG, "BLE advertising failed: errorCode=$errorCode")
            updateStatus("Advertise error ($errorCode)")
        }
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (characteristic.uuid != ProximityProtocol.CHALLENGE_CHAR_UUID) {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, 0, null)
                }
                return
            }

            val key = secretBytes
            if (key == null || value == null || value.size != ProximityProtocol.CHALLENGE_WRITE_LENGTH ||
                value[0] != ProximityProtocol.PROTOCOL_VERSION
            ) {
                Log.w(TAG, "Invalid challenge write from ${device.address} (len=${value?.size})")
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH, 0, null)
                }
                return
            }

            val nonce = value.copyOfRange(1, ProximityProtocol.CHALLENGE_WRITE_LENGTH)
            val response = ProximityProtocol.computeChallengeResponse(key, nonce)
            pendingResponses[device.address] = response
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            if (characteristic.uuid != ProximityProtocol.CHALLENGE_CHAR_UUID) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, 0, null)
                return
            }

            val resp = pendingResponses.remove(device.address)
            if (resp == null) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, 0, null)
                return
            }

            val slice = if (offset < resp.size) resp.copyOfRange(offset, resp.size) else ByteArray(0)
            gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice)

            prefs.unlockCount += 1
            Log.i(TAG, "Served HMAC challenge-response #${prefs.unlockCount} to ${device.address}")
            sendBroadcast(Intent(ACTION_STATE_CHANGED).setPackage(packageName))
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == android.bluetooth.BluetoothProfile.STATE_DISCONNECTED) {
                pendingResponses.remove(device.address)
                // Per BLE Core Spec, connectable legacy advertising stops on connect;
                // restart advertising immediately on disconnect so the beacon stays live.
                if (isRunning) {
                    restartAdvertisingOnly()
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        prefs = KeyStorePrefs(this)
        bluetoothManager = getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        createNotificationChannel()
        registerReceiver(btStateReceiver, IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                prefs.enabled = false
                stopRadio()
                isRunning = false
                updateStatus("Stopped")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RESTART -> {
                stopRadio()
            }
        }

        if (!prefs.hasValidSecret()) {
            Log.w(TAG, "Cannot start BeaconService without a valid 64-hex shared secret")
            updateStatus("Not provisioned (no key)")
            stopSelf()
            return START_NOT_STICKY
        }

        prefs.enabled = true
        isRunning = true
        startForegroundCompat(buildNotification("Starting low-power beacon..."))
        startRadio()
        return START_STICKY
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    @SuppressLint("MissingPermission")
    private fun startRadio() {
        stopRadio()

        val secret = runCatching { ProximityProtocol.parseSecret(prefs.sharedSecret) }.getOrNull()
        if (secret == null) {
            updateStatus("Invalid shared secret")
            return
        }
        secretBytes = secret

        val adapter = bluetoothManager?.adapter
        if (adapter == null || !adapter.isEnabled) {
            updateStatus("Bluetooth is OFF")
            return
        }

        // 1. Open GATT server for on-demand HMAC challenge-response
        val server = bluetoothManager?.openGattServer(this, gattCallback)
        if (server == null) {
            updateStatus("Failed to open GATT server")
            return
        }
        val service = BluetoothGattService(
            ProximityProtocol.SERVICE_UUID,
            BluetoothGattService.SERVICE_TYPE_PRIMARY,
        )
        val challengeChar = BluetoothGattCharacteristic(
            ProximityProtocol.CHALLENGE_CHAR_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_READ,
            BluetoothGattCharacteristic.PERMISSION_WRITE or BluetoothGattCharacteristic.PERMISSION_READ,
        )
        service.addCharacteristic(challengeChar)
        server.addService(service)
        gattServer = server

        // 2. Start hardware-offloaded BLE advertising
        val adv = adapter.bluetoothLeAdvertiser
        if (adv == null) {
            updateStatus("BLE advertising unsupported")
            return
        }
        advertiser = adv

        val profile = prefs.powerProfile
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(profile.advertiseMode)
            .setTxPowerLevel(profile.txPowerLevel)
            .setConnectable(true)
            .setTimeout(0)
            .build()

        val parcelUuid = ParcelUuid(ProximityProtocol.SERVICE_UUID)
        val advPayload = ProximityProtocol.buildAdvPayload(prefs.sharedSecret)
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(true)
            .addServiceUuid(parcelUuid)
            .addServiceData(parcelUuid, advPayload)
            .build()

        adv.startAdvertising(settings, data, advertiseCallback)
    }

    @SuppressLint("MissingPermission")
    private fun restartAdvertisingOnly() {
        val adapter = bluetoothManager?.adapter ?: return
        if (!adapter.isEnabled || !prefs.hasValidSecret()) return
        val adv = adapter.bluetoothLeAdvertiser ?: return
        runCatching { advertiser?.stopAdvertising(advertiseCallback) }
        advertiser = adv
        val profile = prefs.powerProfile
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(profile.advertiseMode)
            .setTxPowerLevel(profile.txPowerLevel)
            .setConnectable(true)
            .setTimeout(0)
            .build()
        val parcelUuid = ParcelUuid(ProximityProtocol.SERVICE_UUID)
        val advPayload = ProximityProtocol.buildAdvPayload(prefs.sharedSecret)
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(true)
            .addServiceUuid(parcelUuid)
            .addServiceData(parcelUuid, advPayload)
            .build()
        adv.startAdvertising(settings, data, advertiseCallback)
    }

    @SuppressLint("MissingPermission")
    private fun stopRadio() {
        runCatching { advertiser?.stopAdvertising(advertiseCallback) }
        advertiser = null
        runCatching { gattServer?.close() }
        gattServer = null
        pendingResponses.clear()
    }

    private fun updateStatus(msg: String) {
        statusMessage = msg
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (isRunning) {
            nm.notify(NOTIF_ID, buildNotification(msg))
        }
        sendBroadcast(Intent(ACTION_STATE_CHANGED).setPackage(packageName))
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ProximityKey Beacon",
                NotificationManager.IMPORTANCE_MIN,
            ).apply {
                description = "Ultra-low-power BLE proximity lock beacon"
                setShowBadge(false)
            }
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, BeaconService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_proximity_key)
            .setContentTitle("ProximityKey")
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .addAction(0, "Pause", stopIntent)
            .build()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(btStateReceiver) }
        stopRadio()
        isRunning = false
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}

package com.proximitylock.key

import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Ultra-low-battery cryptographic BLE protocol (PROXLOCK-CR-v2).
 *
 * Must stay byte-for-byte identical to linux/proximity_lock/protocol.py.
 */
object ProximityProtocol {
    val SERVICE_UUID: UUID = UUID.fromString("0000f7b0-0000-1000-8000-00805f9b34fb")
    val CHALLENGE_CHAR_UUID: UUID = UUID.fromString("f7b00001-7072-6f78-6c6f-636b00000001")

    const val PROTOCOL_VERSION: Byte = 0x02
    const val DEVICE_ID_LENGTH = 4
    const val NONCE_LENGTH = 16
    const val CHALLENGE_WRITE_LENGTH = 1 + NONCE_LENGTH

    private val ID_DOMAIN_PREFIX = "PROXLOCK-ID:".toByteArray(Charsets.UTF_8)
    private val CR_DOMAIN_PREFIX = "PROXLOCK-CR-v2:".toByteArray(Charsets.UTF_8)

    fun parseSecret(secretHex: String): ByteArray {
        val cleaned = secretHex.trim().lowercase()
        require(cleaned.length == 64 && cleaned.all { it in '0'..'9' || it in 'a'..'f' }) {
            "Shared secret must be 64 hex characters (32 bytes)"
        }
        return ByteArray(32) { i ->
            cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun deriveDeviceId(secretBytes: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(ID_DOMAIN_PREFIX)
        md.update(secretBytes)
        return md.digest().copyOfRange(0, DEVICE_ID_LENGTH)
    }

    fun buildAdvPayload(secretHex: String): ByteArray {
        val secretBytes = parseSecret(secretHex)
        val devId = deriveDeviceId(secretBytes)
        val out = ByteArray(1 + DEVICE_ID_LENGTH)
        out[0] = PROTOCOL_VERSION
        System.arraycopy(devId, 0, out, 1, DEVICE_ID_LENGTH)
        return out
    }

    fun computeChallengeResponse(secretBytes: ByteArray, nonce: ByteArray): ByteArray {
        require(nonce.size == NONCE_LENGTH) { "Nonce must be $NONCE_LENGTH bytes" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secretBytes, "HmacSHA256"))
        mac.update(CR_DOMAIN_PREFIX)
        mac.update(nonce)
        return mac.doFinal()
    }

    fun secretFingerprint(secretBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(secretBytes)
        return digest.copyOfRange(0, 4).toHexUpper()
    }

    fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }
    fun ByteArray.toHexUpper(): String = joinToString("") { "%02X".format(it) }
}

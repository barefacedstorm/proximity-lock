package com.proximitylock.key

import com.proximitylock.key.ProximityProtocol.toHexLower
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Cross-platform golden vector tests matching linux/tests/test_proximity_lock.py.
 */
class ProximityProtocolTest {

    companion object {
        private const val GOLDEN_SECRET_HEX =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        private const val GOLDEN_NONCE_HEX =
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"

        // Exact vectors produced by Python proximity_lock/protocol.py
        private const val EXPECTED_ADV_HEX = "02a8628145"
        private const val EXPECTED_DEV_ID_HEX = "a8628145"
        private const val EXPECTED_RESP_HEX =
            "094a9d9ec65dd4bcf83371177b77d29a1c2d66294961eab642097e487dd09e42"
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    @Test
    fun goldenAdvPayloadMatchesPython() {
        val adv = ProximityProtocol.buildAdvPayload(GOLDEN_SECRET_HEX)
        assertEquals(EXPECTED_ADV_HEX, adv.toHexLower())
    }

    @Test
    fun goldenDeviceIdMatchesPython() {
        val secret = ProximityProtocol.parseSecret(GOLDEN_SECRET_HEX)
        val devId = ProximityProtocol.deriveDeviceId(secret)
        assertEquals(EXPECTED_DEV_ID_HEX, devId.toHexLower())
    }

    @Test
    fun goldenChallengeResponseMatchesPython() {
        val secret = ProximityProtocol.parseSecret(GOLDEN_SECRET_HEX)
        val nonce = hexToBytes(GOLDEN_NONCE_HEX)
        val resp = ProximityProtocol.computeChallengeResponse(secret, nonce)
        assertEquals(EXPECTED_RESP_HEX, resp.toHexLower())
    }
}

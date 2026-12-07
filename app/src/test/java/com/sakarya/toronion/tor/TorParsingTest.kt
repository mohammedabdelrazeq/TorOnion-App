package com.sakarya.toronion.tor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class TorParsingTest {

    @Test
    fun parseBootstrapStatus_extractsProgressAndSummary() {
        val sample =
            """NOTICE BOOTSTRAP PROGRESS=50 TAG=loading_descriptors SUMMARY="Loading relay descriptors""""
        val parsed = TorControlClient.parseBootstrapStatus(sample)

        assertEquals(50 to "Loading relay descriptors", parsed)
    }

    @Test
    fun parseBootstrapStatus_handles100PercentDone() {
        val sample = """NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done""""
        val parsed = TorControlClient.parseBootstrapStatus(sample)

        assertEquals(100 to "Done", parsed)
    }

    @Test
    fun parseBootstrapStatus_ignoresNonBootstrapEvents() {
        assertNull(TorControlClient.parseBootstrapStatus("NOTICE CIRCUIT_ESTABLISHED"))
    }

    @Test
    fun parsePortFileContent_extractsLoopbackTcpPort() {
        val content = "PORT=127.0.0.1:42891\n"
        assertEquals(42891, TorManagerService.parsePortFileContent(content))
    }

    @Test
    fun parsePortFileContent_returnsNullForInvalidContent() {
        assertNull(TorManagerService.parsePortFileContent("INVALID"))
        assertNull(TorManagerService.parsePortFileContent("PORT=127.0.0.1:99999"))
    }

    @Test
    fun parseSocksListenerPort_handlesQuotedUnquotedAndMultipleListeners() {
        assertEquals(41235, TorControlClient.parseSocksListenerPort("\"127.0.0.1:41235\""))
        assertEquals(9050, TorControlClient.parseSocksListenerPort("127.0.0.1:9050"))
        assertEquals(
            41235,
            TorControlClient.parseSocksListenerPort("\"[::1]:41236\" \"127.0.0.1:41235\"")
        )
        assertNull(TorControlClient.parseSocksListenerPort(""))
        assertNull(TorControlClient.parseSocksListenerPort("\"127.0.0.1:70000\""))
    }

    @Test
    fun buildTorrc_usesValidOptionsWithoutSocksPortWriteToFile() {
        val torrc = TorManagerService.buildTorrc(
            dataDir = File("/tmp/tor/data"),
            controlPortFile = File("/tmp/tor/control.port"),
            cookieAuthFile = File("/tmp/tor/control_auth_cookie")
        )
        assertTrue(torrc.contains("SocksPort auto ExtendedErrors"))
        assertTrue(torrc.contains("ControlPort auto"))
        assertTrue(torrc.contains("ControlPortWriteToFile /tmp/tor/control.port"))
        assertFalse(torrc.contains("SocksPortWriteToFile"))
    }

    @Test
    fun isBenignAsyncEventMessage_detectsBootstrapAnd650Replies() {
        assertTrue(
            TorControlClient.isBenignAsyncEventMessage(
                "Error reply: NOTICE Bootstrapped 5% (conn): Connecting to a relay"
            )
        )
        assertTrue(TorControlClient.isBenignAsyncEventMessage("650 STATUS_CLIENT NOTICE BOOTSTRAP"))
        assertFalse(TorControlClient.isBenignAsyncEventMessage("Error reply: Unrecognized command"))
        assertFalse(TorControlClient.isBenignAsyncEventMessage(null))
    }

    @Test
    fun normalizeOnionAddress_acceptsValidV3AndRejectsClearnet() {
        val validV3 = "a".repeat(56) + ".onion"
        assertEquals(validV3, TorP2PTransport.normalizeOnionAddress("  http://$validV3:80/  "))
        assertNull(TorP2PTransport.normalizeOnionAddress("example.com"))
        assertNull(TorP2PTransport.normalizeOnionAddress("127.0.0.1"))
        assertNull(TorP2PTransport.normalizeOnionAddress("short.onion"))
    }

    @Test
    fun v3Validators_acceptValidAndRejectLeakedOrMalformedValues() {
        val validId = "4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad"
        val validKey = "ED25519-V3:" + "A".repeat(86) + "=="

        assertTrue(TorControlClient.isValidServiceId(validId))
        assertTrue(TorControlClient.isValidOnionAddress("$validId.onion"))
        assertTrue(TorControlClient.isValidOnionPrivateKey(validKey))

        // Leaked GETINFO socks listener payload and invalid characters
        assertFalse(TorControlClient.isValidServiceId("\"127.0.0.1:39849\""))
        assertFalse(TorControlClient.isValidServiceId("127.0.0.1:39849"))
        assertFalse(TorControlClient.isValidServiceId(validId.uppercase()))
        assertFalse(TorControlClient.isValidServiceId(validId.dropLast(1) + "8")) // '8' not in Base32 a-z2-7
        assertFalse(TorControlClient.isValidServiceId("$validId.onion"))

        assertFalse(TorControlClient.isValidOnionAddress("\"127.0.0.1:39849\".onion"))
        assertFalse(TorControlClient.isValidOnionAddress("127.0.0.1:39849.onion"))
        assertFalse(TorControlClient.isValidOnionAddress(validId))

        assertFalse(TorControlClient.isValidOnionPrivateKey("RSA1024:ABCDEF1234567890"))
        assertFalse(TorControlClient.isValidOnionPrivateKey("ED25519-V3:"))
        assertFalse(TorControlClient.isValidOnionPrivateKey("\"127.0.0.1:39849\""))
    }

    @Test
    fun parseAddOnionReplyLines_parsesValidNewAndRestoredReplies() {
        val validId = "4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad"
        val validKey = "ED25519-V3:" + "B".repeat(86) + "=="

        val created = TorControlClient.parseAddOnionReplyLines(
            replyLines = listOf(
                "250-ServiceID=$validId",
                "250-PrivateKey=$validKey",
                "250 OK"
            ),
            requirePrivateKey = true
        )
        assertEquals(validId, created.serviceId)
        assertEquals("$validId.onion", created.onionAddress)
        assertEquals(validKey, created.privateKey)

        val restored = TorControlClient.parseAddOnionReplyLines(
            replyLines = listOf(
                "ServiceID=$validId",
                "OK"
            ),
            requirePrivateKey = false
        )
        assertEquals(validId, restored.serviceId)
        assertEquals("$validId.onion", restored.onionAddress)
        assertNull(restored.privateKey)
    }

    @Test
    fun parseAddOnionReplyLines_rejectsLeakedGetInfoSocksReply() {
        // Exact regression scenario observed on Peer B: GETINFO net/listeners/socks reply leaking into ADD_ONION
        assertThrows(ControlProtocolDesyncException::class.java) {
            TorControlClient.parseAddOnionReplyLines(
                replyLines = listOf(
                    "net/listeners/socks=\"127.0.0.1:39849\"",
                    "OK"
                ),
                requirePrivateKey = true
            )
        }

        // Also reject with raw 250- prefix
        assertThrows(ControlProtocolDesyncException::class.java) {
            TorControlClient.parseAddOnionReplyLines(
                replyLines = listOf(
                    "250-net/listeners/socks=\"127.0.0.1:39849\"",
                    "250 OK"
                ),
                requirePrivateKey = false
            )
        }

        // Also reject mixed/corrupted reply where a leaked GETINFO line appears alongside ServiceID
        val validId = "4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad"
        assertThrows(ControlProtocolDesyncException::class.java) {
            TorControlClient.parseAddOnionReplyLines(
                replyLines = listOf(
                    "net/listeners/socks=\"127.0.0.1:39849\"",
                    "ServiceID=$validId",
                    "OK"
                ),
                requirePrivateKey = false
            )
        }
    }

    @Test
    fun parseAddOnionReplyLines_rejectsMalformedServiceIdOrInvalidPrivateKey() {
        val validId = "4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad"
        val validKey = "ED25519-V3:" + "C".repeat(86) + "=="

        assertThrows(ControlProtocolDesyncException::class.java) {
            TorControlClient.parseAddOnionReplyLines(
                replyLines = listOf(
                    "ServiceID=\"127.0.0.1:39849\"",
                    "PrivateKey=$validKey",
                    "OK"
                ),
                requirePrivateKey = true
            )
        }

        assertThrows(ControlProtocolDesyncException::class.java) {
            TorControlClient.parseAddOnionReplyLines(
                replyLines = listOf(
                    "ServiceID=$validId",
                    "PrivateKey=NOT_ED25519_KEY",
                    "OK"
                ),
                requirePrivateKey = true
            )
        }

        // Missing PrivateKey when NEW:ED25519-V3 requires one
        assertThrows(ControlProtocolDesyncException::class.java) {
            TorControlClient.parseAddOnionReplyLines(
                replyLines = listOf(
                    "ServiceID=$validId",
                    "OK"
                ),
                requirePrivateKey = true
            )
        }
    }

    @Test
    fun parseGetInfoSingleValue_strictlyMatchesExpectedKey() {
        val socksValue = TorControlClient.parseGetInfoSingleValue(
            replyLines = listOf(
                "250-net/listeners/socks=\"127.0.0.1:39849\"",
                "250 OK"
            ),
            expectedKey = "net/listeners/socks"
        )
        assertEquals("\"127.0.0.1:39849\"", socksValue)

        assertThrows(ControlProtocolDesyncException::class.java) {
            TorControlClient.parseGetInfoSingleValue(
                replyLines = listOf(
                    "250-ServiceID=4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad",
                    "250 OK"
                ),
                expectedKey = "net/listeners/socks"
            )
        }
    }
}

package com.sakarya.toronion.tor

import com.sakarya.toronion.crypto.CryptoPrimitives
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream

class P2PWireProtocolTest {

    private val aliceOnion = "a".repeat(56) + ".onion"
    private val sampleB64 = CryptoPrimitives.toBase64("sample-binary-payload".toByteArray())

    @Test
    fun encodeAndDecode_roundTripsAllSevenFrameTypes() {
        val frames = listOf(
            WireFrame.Hs1(senderOnion = aliceOnion, msg1Base64 = sampleB64),
            WireFrame.Hs2(msg2Base64 = sampleB64),
            WireFrame.Hs3(msg3Base64 = sampleB64),
            WireFrame.HsOk(safetyNumber = "12345-67890-11111-22222-33333-44444-55555-66666"),
            WireFrame.Msg(
                messageUuid = "550e8400-e29b-41d4-a716-446655440000",
                senderOnion = aliceOnion,
                timestampMs = 1_764_885_000_000L,
                envelopeBase64 = sampleB64
            ),
            WireFrame.Ack(messageUuid = "550e8400-e29b-41d4-a716-446655440000"),
            WireFrame.Err(errorCode = "DECRYPT_FAILED")
        )

        for (frame in frames) {
            val encoded = P2PWireProtocol.encode(frame)
            val decoded = P2PWireProtocol.decode("$encoded\r\n")
            assertEquals(frame, decoded)
        }
    }

    @Test
    fun decode_returnsNullForLegacyPlainTextMessages() {
        assertNull(P2PWireProtocol.decode("Hello over Tor v3 SOCKS5!"))
        assertNull(P2PWireProtocol.decode("SELF-PING over Tor v3 circuit @ 10:43:09"))
        assertNull(P2PWireProtocol.decode(""))
    }

    @Test
    fun decode_rejectsMalformedTov1Frames() {
        val malformed = listOf(
            "TOV1|UNKNOWN|abc",
            "TOV1|HS1|not-an-onion|$sampleB64",
            "TOV1|HS1|$aliceOnion|!!!not-base64!!!",
            "TOV1|HS2|extra|field",
            "TOV1|MSG|uuid|$aliceOnion|-1|$sampleB64",
            "TOV1|MSG|uuid|$aliceOnion|notanumber|$sampleB64",
            "TOV1|ACK|",
            "TOV1|ERR"
        )

        for (line in malformed) {
            try {
                P2PWireProtocol.decode(line)
                fail("Expected WireProtocolException for malformed frame: $line")
            } catch (_: WireProtocolException) {
                // Expected
            }
        }
    }

    @Test
    fun oversizedFrames_rejectedByDecodeAndBoundedLineReader() {
        val hugePayload = CryptoPrimitives.toBase64(ByteArray(P2PWireProtocol.MAX_FRAME_BYTES))
        val oversizedLine = "TOV1|HS2|$hugePayload"

        try {
            P2PWireProtocol.decode(oversizedLine)
            fail("Expected WireProtocolException for oversized frame")
        } catch (_: WireProtocolException) {
            // Expected
        }

        val maliciousStream = ByteArrayInputStream(ByteArray(P2PWireProtocol.MAX_FRAME_BYTES + 128) { 'A'.code.toByte() })
        try {
            P2PWireProtocol.readBoundedLine(maliciousStream)
            fail("Expected WireProtocolException from readBoundedLine on unbounded input")
        } catch (_: WireProtocolException) {
            // Expected
        }
    }
}

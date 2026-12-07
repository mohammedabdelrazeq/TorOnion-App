package com.sakarya.toronion.tor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class TorSocks5ClientTest {

    private val testOnion = "4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad.onion"

    @Test
    fun connect_rfc1929AuthAndAllBindReplyAtyps_leavesZeroStrayBytesOnStream() {
        val replyPayloads = listOf(
            // ATYP=0x01 (IPv4: 4 bytes + 2 port bytes)
            byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50),
            // ATYP=0x03 (Domain: 1 len + 9 bytes "tor.local" + 2 port bytes)
            byteArrayOf(0x05, 0x00, 0x00, 0x03, 9) + "tor.local".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x1F, 0x90.toByte()),
            // ATYP=0x04 (IPv6: 16 bytes + 2 port bytes)
            byteArrayOf(0x05, 0x00, 0x00, 0x04) + ByteArray(16) { it.toByte() } + byteArrayOf(0x01, 0xBB.toByte())
        )

        replyPayloads.forEachIndexed { idx, bindReply ->
            val capturedUsername = AtomicReference<String>()
            val capturedHost = AtomicReference<String>()
            val capturedPort = AtomicReference<Int>()

            ServerSocket(0, 4, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { server ->
                val serverThread = thread(start = true) {
                    server.accept().use { client ->
                        val dis = DataInputStream(client.getInputStream())
                        val out = client.getOutputStream()

                        // 1. Verify greeting offers 0x02 (Username/Password)
                        assertEquals(0x05, dis.readUnsignedByte())
                        val nMethods = dis.readUnsignedByte()
                        val methods = ByteArray(nMethods)
                        dis.readFully(methods)
                        assertTrue(methods.contains(0x02.toByte()))

                        // Select 0x02 Username/Password auth
                        out.write(byteArrayOf(0x05, 0x02))
                        out.flush()

                        // 2. Verify RFC 1929 credentials
                        assertEquals(0x01, dis.readUnsignedByte())
                        val uLen = dis.readUnsignedByte()
                        val uBytes = ByteArray(uLen)
                        dis.readFully(uBytes)
                        capturedUsername.set(String(uBytes, Charsets.US_ASCII))

                        val pLen = dis.readUnsignedByte()
                        val pBytes = ByteArray(pLen)
                        dis.readFully(pBytes)
                        assertEquals("1", String(pBytes, Charsets.US_ASCII))

                        out.write(byteArrayOf(0x01, 0x00))
                        out.flush()

                        // 3. Verify CONNECT ATYP=0x03 (.onion domain)
                        assertEquals(0x05, dis.readUnsignedByte())
                        assertEquals(0x01, dis.readUnsignedByte())
                        assertEquals(0x00, dis.readUnsignedByte())
                        assertEquals(0x03, dis.readUnsignedByte())
                        val hostLen = dis.readUnsignedByte()
                        val hostBytes = ByteArray(hostLen)
                        dis.readFully(hostBytes)
                        capturedHost.set(String(hostBytes, Charsets.US_ASCII))
                        capturedPort.set(dis.readUnsignedShort())

                        // 4. Send SOCKS5 reply immediately followed by application payload
                        out.write(bindReply)
                        out.write("TOV1|ACK|uuid-$idx\n".toByteArray(Charsets.UTF_8))
                        out.flush()
                    }
                }

                TorSocks5Client.connect(
                    targetOnion = testOnion,
                    targetPort = 80,
                    socksPort = server.localPort,
                    attemptTag = "retry-$idx"
                ).use { socket ->
                    val firstAppLine = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8)).readLine()
                    assertEquals("TOV1|ACK|uuid-$idx", firstAppLine)
                }

                serverThread.join(3_000)
                assertEquals("to-retry-$idx", capturedUsername.get())
                assertEquals(testOnion, capturedHost.get())
                assertEquals(80, capturedPort.get())
            }
        }
    }

    @Test
    fun connect_noAuthFallback_succeedsCleanly() {
        ServerSocket(0, 4, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { server ->
            val serverThread = thread(start = true) {
                server.accept().use { client ->
                    val dis = DataInputStream(client.getInputStream())
                    val out = client.getOutputStream()

                    assertEquals(0x05, dis.readUnsignedByte())
                    val nMethods = dis.readUnsignedByte()
                    dis.readFully(ByteArray(nMethods))

                    // Select 0x00 No-Auth fallback
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()

                    // Read CONNECT request
                    assertEquals(0x05, dis.readUnsignedByte())
                    assertEquals(0x01, dis.readUnsignedByte())
                    assertEquals(0x00, dis.readUnsignedByte())
                    assertEquals(0x03, dis.readUnsignedByte())
                    val hostLen = dis.readUnsignedByte()
                    dis.readFully(ByteArray(hostLen))
                    dis.readUnsignedShort()

                    out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.write("OK\n".toByteArray(Charsets.UTF_8))
                    out.flush()
                }
            }

            TorSocks5Client.connect(
                targetOnion = testOnion,
                targetPort = 80,
                socksPort = server.localPort,
                attemptTag = "noauth"
            ).use { socket ->
                val line = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.UTF_8)).readLine()
                assertEquals("OK", line)
            }
            serverThread.join(3_000)
        }
    }

    @Test
    fun connect_torV3ExtendedErrorCodes_mapToTorSocks5ExceptionWithStaleFlag() {
        val cases = listOf(
            Triple(TorSocks5Client.REP_TOR_HS_DESC_NOT_FOUND, true, "0xF0"),
            Triple(TorSocks5Client.REP_TOR_HS_INTRO_FAILED, true, "0xF2"),
            Triple(TorSocks5Client.REP_TOR_HS_REND_FAILED, true, "0xF3"),
            Triple(TorSocks5Client.REP_TOR_HS_INTRO_TIMEDOUT, true, "0xF7"),
            Triple(TorSocks5Client.REP_TOR_HS_BAD_ADDRESS, false, "0xF6"),
            Triple(TorSocks5Client.REP_CONNECTION_REFUSED, false, "0x05")
        )

        for ((code, expectedStale, codeLabel) in cases) {
            ServerSocket(0, 4, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { server ->
                val serverThread = thread(start = true) {
                    server.accept().use { client ->
                        val dis = DataInputStream(client.getInputStream())
                        val out = client.getOutputStream()

                        dis.readUnsignedByte()
                        val nMethods = dis.readUnsignedByte()
                        dis.readFully(ByteArray(nMethods))
                        out.write(byteArrayOf(0x05, 0x00))
                        out.flush()

                        // Drain CONNECT request
                        dis.readFully(ByteArray(4))
                        val hostLen = dis.readUnsignedByte()
                        dis.readFully(ByteArray(hostLen + 2))

                        // Return Tor v3 ExtendedError reply
                        out.write(byteArrayOf(0x05, code.toByte(), 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                    }
                }

                try {
                    TorSocks5Client.connect(
                        targetOnion = testOnion,
                        targetPort = 80,
                        socksPort = server.localPort,
                        attemptTag = "err-$codeLabel"
                    )
                    fail("Expected TorSocks5Exception for reply code $codeLabel")
                } catch (e: TorSocks5Exception) {
                    assertEquals(code, e.replyCode)
                    assertEquals(expectedStale, e.isStaleDescriptorLikely)
                    assertTrue("Expected message to mention $codeLabel: ${e.friendlyMessage}", e.friendlyMessage.contains(codeLabel))
                    assertFalse(e.friendlyMessage.contains("Malformed reply", ignoreCase = true))
                }

                serverThread.join(3_000)
            }
        }
    }

    @Test
    fun connect_abruptSocketEofDuringHandshake_throwsCleanTorSocks5Exception() {
        ServerSocket(0, 4, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { server ->
            val serverThread = thread(start = true) {
                server.accept().use { client ->
                    val dis = DataInputStream(client.getInputStream())
                    val out = client.getOutputStream()

                    dis.readUnsignedByte()
                    val nMethods = dis.readUnsignedByte()
                    dis.readFully(ByteArray(nMethods))
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()

                    // Read CONNECT then abruptly close socket without sending a reply
                    dis.readFully(ByteArray(4))
                    val hostLen = dis.readUnsignedByte()
                    dis.readFully(ByteArray(hostLen + 2))
                }
            }

            try {
                TorSocks5Client.connect(
                    targetOnion = testOnion,
                    targetPort = 80,
                    socksPort = server.localPort,
                    attemptTag = "eof-test"
                )
                fail("Expected TorSocks5Exception on abrupt EOF")
            } catch (e: TorSocks5Exception) {
                assertEquals(-1, e.replyCode)
                assertTrue(e.isStaleDescriptorLikely)
                assertTrue(e.friendlyMessage.contains("closed SOCKS5 connection unexpectedly", ignoreCase = true))
                assertFalse(e.friendlyMessage.contains("Malformed reply", ignoreCase = true))
            }

            serverThread.join(3_000)
        }
    }
}

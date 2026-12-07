package com.sakarya.toronion.tor

import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Structured SOCKS5 / Tor v3 Onion Service connection exception.
 *
 * Replaces Java's opaque `Socket(Proxy.Type.SOCKS)` `"Malformed reply from SOCKS server"`
 * errors with exact RFC 1928 & Tor v3 `ExtendedErrors` (`0xF0–0xF7`) diagnostics and signals
 * whether a `SIGNAL NEWNYM` descriptor cache refresh is likely to resolve the failure.
 */
class TorSocks5Exception(
    val replyCode: Int,
    val friendlyMessage: String,
    val isStaleDescriptorLikely: Boolean,
    cause: Throwable? = null
) : IOException(friendlyMessage, cause)

/**
 * Pure-Kotlin RFC 1928 + RFC 1929 + Tor v3 ExtendedErrors SOCKS5 client.
 *
 * Security & Reliability guarantees:
 * - Connects directly to numeric IPv4 loopback `127.0.0.1:<socksPort>` (zero local DNS lookups).
 * - Sends `.onion` hostnames strictly via `ATYP = 0x03` (`DOMAINNAME`) so Tor performs resolution.
 * - Uses per-attempt RFC 1929 Username/Password credentials (`IsolateSOCKSAuth`) so retries build
 *   fresh Tor circuits rather than reusing stale/broken ones (with clean fallback to `0x00` No-Auth).
 * - Consumes the exact remaining `BND.ADDR + BND.PORT` bytes on `REP = 0x00` so zero stray bytes
 *   ever remain in the stream before `TOV1|` framing begins.
 * - Maps Tor v3 ExtendedErrors (`0xF0–0xF7`) and standard RFC 1928 codes cleanly.
 */
object TorSocks5Client {

    const val SOCKS_VERSION = 0x05
    const val AUTH_NO_AUTH = 0x00
    const val AUTH_USER_PASS = 0x02
    const val AUTH_NO_ACCEPTABLE = 0xFF

    const val RFC1929_VERSION = 0x01
    const val RFC1929_STATUS_SUCCESS = 0x00

    const val CMD_CONNECT = 0x01
    const val RSV = 0x00

    const val ATYP_IPV4 = 0x01
    const val ATYP_DOMAIN = 0x03
    const val ATYP_IPV6 = 0x04

    const val REP_SUCCEEDED = 0x00

    // Standard RFC 1928 reply codes
    const val REP_GENERAL_FAILURE = 0x01
    const val REP_NOT_ALLOWED = 0x02
    const val REP_NETWORK_UNREACHABLE = 0x03
    const val REP_HOST_UNREACHABLE = 0x04
    const val REP_CONNECTION_REFUSED = 0x05
    const val REP_TTL_EXPIRED = 0x06
    const val REP_COMMAND_NOT_SUPPORTED = 0x07
    const val REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

    // Tor v3 ExtendedErrors (`SocksPort ... ExtendedErrors`) reply codes
    const val REP_TOR_HS_DESC_NOT_FOUND = 0xF0
    const val REP_TOR_HS_DESC_INVALID = 0xF1
    const val REP_TOR_HS_INTRO_FAILED = 0xF2
    const val REP_TOR_HS_REND_FAILED = 0xF3
    const val REP_TOR_HS_MISSING_CLIENT_AUTH = 0xF4
    const val REP_TOR_HS_WRONG_CLIENT_AUTH = 0xF5
    const val REP_TOR_HS_BAD_ADDRESS = 0xF6
    const val REP_TOR_HS_INTRO_TIMEDOUT = 0xF7

    const val DEFAULT_LOCAL_CONNECT_TIMEOUT_MS = 5_000
    const val DEFAULT_HANDSHAKE_TIMEOUT_MS = 25_000
    const val DEFAULT_IO_TIMEOUT_MS = 20_000

    /**
     * Opens a Tor-routed TCP stream to [targetOnion]:[targetPort] via `127.0.0.1:[socksPort]`.
     *
     * On success, returns a connected [Socket] positioned cleanly at byte 0 of the peer stream
     * with `soTimeout = ioTimeoutMs`. On any failure, closes the socket and throws [TorSocks5Exception]
     * or [java.net.SocketTimeoutException].
     */
    @Throws(IOException::class)
    fun connect(
        targetOnion: String,
        targetPort: Int,
        socksPort: Int,
        attemptTag: String? = null,
        localConnectTimeoutMs: Int = DEFAULT_LOCAL_CONNECT_TIMEOUT_MS,
        handshakeTimeoutMs: Int = DEFAULT_HANDSHAKE_TIMEOUT_MS,
        ioTimeoutMs: Int = DEFAULT_IO_TIMEOUT_MS
    ): Socket {
        val normalizedHost = targetOnion.trim().lowercase()
        require(normalizedHost.endsWith(".onion") && normalizedHost.length in 7..255) {
            "TorSocks5Client only accepts valid .onion hostnames: $targetOnion"
        }
        require(targetPort in 1..65535) { "Invalid target port: $targetPort" }
        require(socksPort in 1..65535) { "Invalid Tor SOCKS5 port: $socksPort" }

        val hostBytes = normalizedHost.toByteArray(Charsets.US_ASCII)
        require(hostBytes.size in 1..255) { "Hostname length out of SOCKS5 bounds: ${hostBytes.size}" }

        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(loopback, socksPort), localConnectTimeoutMs)
            socket.tcpNoDelay = true
            socket.soTimeout = handshakeTimeoutMs

            val input = socket.getInputStream()
            val output = socket.getOutputStream()

            // 1. SOCKS5 Method Selection: prefer RFC 1929 Username/Password (0x02) for
            //    Tor IsolateSOCKSAuth circuit isolation, with clean fallback to No-Auth (0x00).
            output.write(
                byteArrayOf(
                    SOCKS_VERSION.toByte(),
                    0x02,
                    AUTH_USER_PASS.toByte(),
                    AUTH_NO_AUTH.toByte()
                )
            )
            output.flush()

            val methodReply = readExact(input, 2, "method selection")
            val serverVer = methodReply[0].toInt() and 0xFF
            val selectedMethod = methodReply[1].toInt() and 0xFF
            if (serverVer != SOCKS_VERSION) {
                throw TorSocks5Exception(
                    replyCode = -1,
                    friendlyMessage = "Unexpected SOCKS version from Tor: 0x${serverVer.toString(16)}",
                    isStaleDescriptorLikely = false
                )
            }

            when (selectedMethod) {
                AUTH_USER_PASS -> {
                    performRfc1929Auth(input, output, attemptTag)
                }

                AUTH_NO_AUTH -> {
                    // Server chose No-Auth fallback; proceed directly to CONNECT.
                }

                AUTH_NO_ACCEPTABLE -> {
                    throw TorSocks5Exception(
                        replyCode = AUTH_NO_ACCEPTABLE,
                        friendlyMessage = "Tor SOCKS5 rejected offered authentication methods (0xFF)",
                        isStaleDescriptorLikely = false
                    )
                }

                else -> {
                    throw TorSocks5Exception(
                        replyCode = selectedMethod,
                        friendlyMessage = "Tor SOCKS5 selected unsupported auth method: 0x${selectedMethod.toString(16)}",
                        isStaleDescriptorLikely = false
                    )
                }
            }

            // 2. SOCKS5 CONNECT Request with ATYP=0x03 (DOMAINNAME) -> zero local DNS leaks.
            val connectReq = ByteArray(4 + 1 + hostBytes.size + 2)
            connectReq[0] = SOCKS_VERSION.toByte()
            connectReq[1] = CMD_CONNECT.toByte()
            connectReq[2] = RSV.toByte()
            connectReq[3] = ATYP_DOMAIN.toByte()
            connectReq[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, connectReq, 5, hostBytes.size)
            connectReq[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
            connectReq[6 + hostBytes.size] = (targetPort and 0xFF).toByte()

            output.write(connectReq)
            output.flush()

            // 3. SOCKS5 CONNECT Reply Header: [VER, REP, RSV, ATYP]
            val replyHeader = readExact(input, 4, "CONNECT reply header")
            val replyVer = replyHeader[0].toInt() and 0xFF
            val replyCode = replyHeader[1].toInt() and 0xFF
            val atyp = replyHeader[3].toInt() and 0xFF

            if (replyVer != SOCKS_VERSION) {
                throw TorSocks5Exception(
                    replyCode = -1,
                    friendlyMessage = "Invalid SOCKS5 CONNECT reply version: 0x${replyVer.toString(16)}",
                    isStaleDescriptorLikely = false
                )
            }

            if (replyCode != REP_SUCCEEDED) {
                throw mapReplyCode(replyCode)
            }

            // 4. Consume exact remaining BND.ADDR + BND.PORT bytes so zero stray bytes leak into TOV1|.
            when (atyp) {
                ATYP_IPV4 -> readExact(input, 4 + 2, "CONNECT IPv4 bind address")
                ATYP_DOMAIN -> {
                    val lenByte = readExact(input, 1, "CONNECT domain length")[0].toInt() and 0xFF
                    readExact(input, lenByte + 2, "CONNECT domain bind address")
                }

                ATYP_IPV6 -> readExact(input, 16 + 2, "CONNECT IPv6 bind address")
                else -> throw TorSocks5Exception(
                    replyCode = -1,
                    friendlyMessage = "Unsupported SOCKS5 reply ATYP: 0x${atyp.toString(16)}",
                    isStaleDescriptorLikely = false
                )
            }

            socket.soTimeout = ioTimeoutMs
            return socket
        } catch (t: Throwable) {
            runCatching { socket.close() }
            throw t
        }
    }

    private fun performRfc1929Auth(
        input: InputStream,
        output: java.io.OutputStream,
        attemptTag: String?
    ) {
        val cleanTag = (attemptTag?.takeIf { it.isNotBlank() } ?: System.nanoTime().toString())
            .filter { it.code in 33..126 }
            .ifEmpty { System.nanoTime().toString() }
        val username = "to-$cleanTag".take(255).toByteArray(Charsets.US_ASCII)
        val password = "1".toByteArray(Charsets.US_ASCII)

        val authPacket = ByteArray(1 + 1 + username.size + 1 + password.size)
        var offset = 0
        authPacket[offset++] = RFC1929_VERSION.toByte()
        authPacket[offset++] = username.size.toByte()
        System.arraycopy(username, 0, authPacket, offset, username.size)
        offset += username.size
        authPacket[offset++] = password.size.toByte()
        System.arraycopy(password, 0, authPacket, offset, password.size)

        output.write(authPacket)
        output.flush()

        val authReply = readExact(input, 2, "RFC 1929 auth reply")
        val authVer = authReply[0].toInt() and 0xFF
        val authStatus = authReply[1].toInt() and 0xFF
        if (authVer != RFC1929_VERSION || authStatus != RFC1929_STATUS_SUCCESS) {
            throw TorSocks5Exception(
                replyCode = authStatus,
                friendlyMessage = "Tor SOCKS5 isolation auth failed (ver=0x${authVer.toString(16)}, status=0x${authStatus.toString(16)})",
                isStaleDescriptorLikely = false
            )
        }
    }

    private fun readExact(input: InputStream, length: Int, phase: String): ByteArray {
        val buffer = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(buffer, offset, length - offset)
            if (read == -1) {
                throw TorSocks5Exception(
                    replyCode = -1,
                    friendlyMessage = "Tor closed SOCKS5 connection unexpectedly during $phase",
                    isStaleDescriptorLikely = true
                )
            }
            offset += read
        }
        return buffer
    }

    /** Maps RFC 1928 and Tor v3 ExtendedErrors (`0xF0–0xF7`) reply codes to [TorSocks5Exception]. */
    fun mapReplyCode(replyCode: Int): TorSocks5Exception {
        val code = replyCode and 0xFF
        return when (code) {
            REP_GENERAL_FAILURE -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Tor general SOCKS failure (0x01) — retrying on fresh circuit",
                isStaleDescriptorLikely = true
            )

            REP_NOT_ALLOWED -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Tor connection not allowed by ruleset (0x02)",
                isStaleDescriptorLikely = false
            )

            REP_NETWORK_UNREACHABLE -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Tor network unreachable (0x03)",
                isStaleDescriptorLikely = false
            )

            REP_HOST_UNREACHABLE -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Tor host unreachable (0x04) — peer may be offline or restarting",
                isStaleDescriptorLikely = true
            )

            REP_CONNECTION_REFUSED -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Peer refused P2P connection (0x05)",
                isStaleDescriptorLikely = false
            )

            REP_TTL_EXPIRED -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Tor circuit timed out / TTL expired (0x06)",
                isStaleDescriptorLikely = true
            )

            REP_COMMAND_NOT_SUPPORTED -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "SOCKS5 command not supported (0x07)",
                isStaleDescriptorLikely = false
            )

            REP_ADDRESS_TYPE_NOT_SUPPORTED -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "SOCKS5 address type not supported (0x08)",
                isStaleDescriptorLikely = false
            )

            REP_TOR_HS_DESC_NOT_FOUND -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Peer onion descriptor not found — peer offline (0xF0)",
                isStaleDescriptorLikely = true
            )

            REP_TOR_HS_DESC_INVALID -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Peer onion descriptor invalid (0xF1)",
                isStaleDescriptorLikely = false
            )

            REP_TOR_HS_INTRO_FAILED -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Peer introduction failed — peer restarted / stale descriptor (0xF2)",
                isStaleDescriptorLikely = true
            )

            REP_TOR_HS_REND_FAILED -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Onion service rendezvous failed (0xF3)",
                isStaleDescriptorLikely = true
            )

            REP_TOR_HS_MISSING_CLIENT_AUTH -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Onion service requires client authorization (0xF4)",
                isStaleDescriptorLikely = false
            )

            REP_TOR_HS_WRONG_CLIENT_AUTH -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Onion service rejected client authorization (0xF5)",
                isStaleDescriptorLikely = false
            )

            REP_TOR_HS_BAD_ADDRESS -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Invalid Tor v3 .onion address (0xF6)",
                isStaleDescriptorLikely = false
            )

            REP_TOR_HS_INTRO_TIMEDOUT -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Peer introduction point timed out — refreshing descriptor (0xF7)",
                isStaleDescriptorLikely = true
            )

            else -> TorSocks5Exception(
                replyCode = code,
                friendlyMessage = "Tor SOCKS5 error (0x${code.toString(16).uppercase().padStart(2, '0')})",
                isStaleDescriptorLikely = false
            )
        }
    }
}

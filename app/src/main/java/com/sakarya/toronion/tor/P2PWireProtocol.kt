package com.sakarya.toronion.tor

import com.sakarya.toronion.crypto.CryptoPrimitives
import java.io.ByteArrayOutputStream
import java.io.InputStream

/** Thrown when a `TOV1|` wire frame is malformed, oversized, or fails validation. */
class WireProtocolException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * Month 3 — Tasks 6.1 & 6.2: Strict pure-Kotlin v1 P2P Wire Protocol frames (`TOV1|<TYPE>|...`).
 *
 * Uses pipe-delimited Base64-safe frames terminated by `\n` with zero `org.json` dependency so
 * protocol encoding/decoding runs identically on Android and pure-JVM unit tests.
 */
sealed interface WireFrame {
    data class Hs1(
        val senderOnion: String,
        val msg1Base64: String
    ) : WireFrame

    data class Hs2(
        val msg2Base64: String
    ) : WireFrame

    data class Hs3(
        val msg3Base64: String
    ) : WireFrame

    data class HsOk(
        val safetyNumber: String
    ) : WireFrame

    data class Msg(
        val messageUuid: String,
        val senderOnion: String,
        val timestampMs: Long,
        val envelopeBase64: String
    ) : WireFrame

    data class Ack(
        val messageUuid: String
    ) : WireFrame

    data class Err(
        val errorCode: String
    ) : WireFrame
}

/**
 * Pure-Kotlin encoder, decoder, and DoS-safe bounded line reader for `TOV1|` P2P frames.
 */
object P2PWireProtocol {
    const val VERSION_PREFIX = "TOV1"
    const val HEADER_PREFIX = "$VERSION_PREFIX|"
    const val MAX_FRAME_BYTES = 65_536 // 64 KB strict cap

    private const val TYPE_HS1 = "HS1"
    private const val TYPE_HS2 = "HS2"
    private const val TYPE_HS3 = "HS3"
    private const val TYPE_HS_OK = "HS_OK"
    private const val TYPE_MSG = "MSG"
    private const val TYPE_ACK = "ACK"
    private const val TYPE_ERR = "ERR"

    /** Encodes [frame] into a single `TOV1|...` line (without trailing `\n`). */
    fun encode(frame: WireFrame): String {
        val encoded = when (frame) {
            is WireFrame.Hs1 -> {
                val onion = requireValidOnion(frame.senderOnion, "senderOnion")
                val b64 = requireValidBase64(frame.msg1Base64, "msg1Base64")
                "$VERSION_PREFIX|$TYPE_HS1|$onion|$b64"
            }

            is WireFrame.Hs2 -> {
                val b64 = requireValidBase64(frame.msg2Base64, "msg2Base64")
                "$VERSION_PREFIX|$TYPE_HS2|$b64"
            }

            is WireFrame.Hs3 -> {
                val b64 = requireValidBase64(frame.msg3Base64, "msg3Base64")
                "$VERSION_PREFIX|$TYPE_HS3|$b64"
            }

            is WireFrame.HsOk -> {
                val fp = requireSafeToken(frame.safetyNumber, "safetyNumber")
                "$VERSION_PREFIX|$TYPE_HS_OK|$fp"
            }

            is WireFrame.Msg -> {
                val uuid = requireSafeToken(frame.messageUuid, "messageUuid")
                val onion = requireValidOnion(frame.senderOnion, "senderOnion")
                if (frame.timestampMs < 0L) {
                    throw WireProtocolException("timestampMs must be non-negative.")
                }
                val envB64 = requireValidBase64(frame.envelopeBase64, "envelopeBase64")
                "$VERSION_PREFIX|$TYPE_MSG|$uuid|$onion|${frame.timestampMs}|$envB64"
            }

            is WireFrame.Ack -> {
                val uuid = requireSafeToken(frame.messageUuid, "messageUuid")
                "$VERSION_PREFIX|$TYPE_ACK|$uuid"
            }

            is WireFrame.Err -> {
                val code = requireSafeToken(frame.errorCode, "errorCode")
                "$VERSION_PREFIX|$TYPE_ERR|$code"
            }
        }

        if (encoded.toByteArray(Charsets.UTF_8).size > MAX_FRAME_BYTES) {
            throw WireProtocolException("Encoded frame exceeds MAX_FRAME_BYTES ($MAX_FRAME_BYTES).")
        }
        return encoded
    }

    /** Encodes [frame] with a trailing newline terminator (`\n`). */
    fun encodeLine(frame: WireFrame): String = "${encode(frame)}\n"

    /**
     * Decodes a received line into a [WireFrame].
     *
     * Returns `null` if [rawLine] does NOT start with `TOV1|` so callers can fall back cleanly
     * to legacy Month 2 plain UTF-8 Self-Ping messages.
     *
     * @throws WireProtocolException if a `TOV1|` frame is oversized, truncated, or malformed.
     */
    fun decode(rawLine: String): WireFrame? {
        val line = rawLine.trimEnd('\r', '\n')
        if (!line.startsWith(HEADER_PREFIX)) {
            return null
        }

        val byteSize = line.toByteArray(Charsets.UTF_8).size
        if (byteSize > MAX_FRAME_BYTES) {
            throw WireProtocolException("Incoming TOV1 frame exceeds MAX_FRAME_BYTES ($byteSize > $MAX_FRAME_BYTES).")
        }
        if (line.contains('\r') || line.contains('\n')) {
            throw WireProtocolException("TOV1 frame must not contain embedded line breaks.")
        }

        val parts = line.split('|')
        if (parts.size < 3) {
            throw WireProtocolException("Malformed TOV1 frame: insufficient fields (${parts.size}).")
        }

        return when (val type = parts[1]) {
            TYPE_HS1 -> {
                requirePartCount(parts, 4, TYPE_HS1)
                WireFrame.Hs1(
                    senderOnion = requireValidOnion(parts[2], "senderOnion"),
                    msg1Base64 = requireValidBase64(parts[3], "msg1Base64")
                )
            }

            TYPE_HS2 -> {
                requirePartCount(parts, 3, TYPE_HS2)
                WireFrame.Hs2(
                    msg2Base64 = requireValidBase64(parts[2], "msg2Base64")
                )
            }

            TYPE_HS3 -> {
                requirePartCount(parts, 3, TYPE_HS3)
                WireFrame.Hs3(
                    msg3Base64 = requireValidBase64(parts[2], "msg3Base64")
                )
            }

            TYPE_HS_OK -> {
                requirePartCount(parts, 3, TYPE_HS_OK)
                WireFrame.HsOk(
                    safetyNumber = requireSafeToken(parts[2], "safetyNumber")
                )
            }

            TYPE_MSG -> {
                requirePartCount(parts, 6, TYPE_MSG)
                val ts = parts[4].toLongOrNull()
                    ?.takeIf { it >= 0L }
                    ?: throw WireProtocolException("Invalid MSG timestampMs: '${parts[4]}'")
                WireFrame.Msg(
                    messageUuid = requireSafeToken(parts[2], "messageUuid"),
                    senderOnion = requireValidOnion(parts[3], "senderOnion"),
                    timestampMs = ts,
                    envelopeBase64 = requireValidBase64(parts[5], "envelopeBase64")
                )
            }

            TYPE_ACK -> {
                requirePartCount(parts, 3, TYPE_ACK)
                WireFrame.Ack(
                    messageUuid = requireSafeToken(parts[2], "messageUuid")
                )
            }

            TYPE_ERR -> {
                requirePartCount(parts, 3, TYPE_ERR)
                WireFrame.Err(
                    errorCode = requireSafeToken(parts[2], "errorCode")
                )
            }

            else -> throw WireProtocolException("Unknown TOV1 frame type: '$type'")
        }
    }

    /**
     * Reads a single `\n`-terminated UTF-8 line from [input] while strictly capping memory at
     * [maxBytes] (default 64 KB) to prevent memory exhaustion DoS from malicious peers.
     *
     * Returns `null` on clean EOF before any bytes are read.
     */
    fun readBoundedLine(
        input: InputStream,
        maxBytes: Int = MAX_FRAME_BYTES
    ): String? {
        val out = ByteArrayOutputStream(256)
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (out.size() == 0) null else out.toString(Charsets.UTF_8.name())
            }
            if (b == '\n'.code) {
                val bytes = out.toByteArray()
                val end = if (bytes.isNotEmpty() && bytes.last() == '\r'.code.toByte()) {
                    bytes.size - 1
                } else {
                    bytes.size
                }
                return String(bytes, 0, end, Charsets.UTF_8)
            }
            if (out.size() >= maxBytes) {
                throw WireProtocolException("Incoming line exceeded MAX_FRAME_BYTES ($maxBytes bytes).")
            }
            out.write(b)
        }
    }

    private fun requirePartCount(parts: List<String>, expected: Int, type: String) {
        if (parts.size != expected) {
            throw WireProtocolException(
                "Malformed TOV1|$type frame: expected $expected fields, got ${parts.size}."
            )
        }
    }

    private fun requireSafeToken(value: String, field: String): String {
        if (value.isBlank() || value.contains('|') || value.contains('\r') || value.contains('\n')) {
            throw WireProtocolException("Invalid TOV1 field '$field'.")
        }
        return value
    }

    private fun requireValidOnion(value: String, field: String): String {
        val token = requireSafeToken(value, field)
        return TorP2PTransport.normalizeOnionAddress(token)
            ?: throw WireProtocolException("Invalid .onion address in field '$field'.")
    }

    private fun requireValidBase64(value: String, field: String): String {
        val token = requireSafeToken(value, field)
        try {
            val decoded = CryptoPrimitives.fromBase64(token)
            if (decoded.isEmpty()) {
                throw WireProtocolException("Empty Base64 payload in field '$field'.")
            }
        } catch (e: IllegalArgumentException) {
            throw WireProtocolException("Invalid Base64 in field '$field'.", e)
        }
        return token
    }
}

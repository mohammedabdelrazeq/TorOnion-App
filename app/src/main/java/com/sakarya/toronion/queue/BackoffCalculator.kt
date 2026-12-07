package com.sakarya.toronion.queue

import java.security.SecureRandom

/**
 * Month 3 — Task 6.2: Exponential Backoff Calculator for Store-and-Forward Delivery.
 *
 * Schedule (excluding jitter):
 * - Retry 1:   5s
 * - Retry 2:  10s
 * - Retry 3:  20s
 * - Retry 4:  40s
 * - Retry 5:  80s
 * - Retry 6+: 120s (capped at [MAX_DELAY_MS])
 */
object BackoffCalculator {
    const val BASE_DELAY_MS = 5_000L
    const val MAX_DELAY_MS = 120_000L
    const val MAX_JITTER_MS = 1_500L
    const val MAX_RETRIES = 20

    private val random = SecureRandom()

    /**
     * Computes the next retry delay in milliseconds for [retryCount] (1-based) plus clamped jitter.
     */
    fun computeDelayMs(
        retryCount: Int,
        jitterMs: Long = defaultJitterMs()
    ): Long {
        val effectiveRetry = retryCount.coerceAtLeast(1)
        val shift = minOf(effectiveRetry - 1, 10)
        val base = minOf(BASE_DELAY_MS * (1L shl shift), MAX_DELAY_MS)
        val clampedJitter = jitterMs.coerceIn(0L, MAX_JITTER_MS)
        return base + clampedJitter
    }

    /** Returns true once [retryCount] reaches or exceeds [MAX_RETRIES]. */
    fun isExhausted(retryCount: Int): Boolean = retryCount >= MAX_RETRIES

    /** Generates a random jitter value in `[0, MAX_JITTER_MS]`. */
    fun defaultJitterMs(): Long = (random.nextInt((MAX_JITTER_MS + 1).toInt())).toLong()
}

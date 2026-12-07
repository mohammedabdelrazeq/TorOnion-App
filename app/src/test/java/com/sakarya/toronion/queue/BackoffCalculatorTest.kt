package com.sakarya.toronion.queue

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BackoffCalculatorTest {

    @Test
    fun computeDelayMs_followsExponentialProgressionAndCapsAt120Seconds() {
        assertEquals(5_000L, BackoffCalculator.computeDelayMs(retryCount = 1, jitterMs = 0L))
        assertEquals(10_000L, BackoffCalculator.computeDelayMs(retryCount = 2, jitterMs = 0L))
        assertEquals(20_000L, BackoffCalculator.computeDelayMs(retryCount = 3, jitterMs = 0L))
        assertEquals(40_000L, BackoffCalculator.computeDelayMs(retryCount = 4, jitterMs = 0L))
        assertEquals(80_000L, BackoffCalculator.computeDelayMs(retryCount = 5, jitterMs = 0L))
        assertEquals(120_000L, BackoffCalculator.computeDelayMs(retryCount = 6, jitterMs = 0L))
        assertEquals(120_000L, BackoffCalculator.computeDelayMs(retryCount = 15, jitterMs = 0L))
    }

    @Test
    fun computeDelayMs_clampsJitterBetweenZeroAndMaxJitter() {
        assertEquals(5_000L, BackoffCalculator.computeDelayMs(retryCount = 1, jitterMs = -500L))
        assertEquals(5_750L, BackoffCalculator.computeDelayMs(retryCount = 1, jitterMs = 750L))
        assertEquals(
            5_000L + BackoffCalculator.MAX_JITTER_MS,
            BackoffCalculator.computeDelayMs(retryCount = 1, jitterMs = 99_999L)
        )
    }

    @Test
    fun isExhausted_triggersAtMaxRetries() {
        assertFalse(BackoffCalculator.isExhausted(0))
        assertFalse(BackoffCalculator.isExhausted(BackoffCalculator.MAX_RETRIES - 1))
        assertTrue(BackoffCalculator.isExhausted(BackoffCalculator.MAX_RETRIES))
        assertTrue(BackoffCalculator.isExhausted(BackoffCalculator.MAX_RETRIES + 5))
    }
}

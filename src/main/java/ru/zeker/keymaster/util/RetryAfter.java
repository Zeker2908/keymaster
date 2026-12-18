package ru.zeker.keymaster.util;

import java.time.Duration;

/**
 * Преобразование {@code Retry-After} (секунды) из длительности ожидания.
 */
public final class RetryAfter {

    private RetryAfter() {
    }

    /**
     * Округляет длительность вверх до целых секунд, но не меньше одной.
     */
    public static long seconds(Duration retryAfter) {
        if (retryAfter == null || retryAfter.isZero() || retryAfter.isNegative()) {
            return 1;
        }
        return Math.max(1, (retryAfter.toMillis() + 999) / 1000);
    }
}

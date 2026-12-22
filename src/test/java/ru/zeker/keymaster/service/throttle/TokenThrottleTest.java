package ru.zeker.keymaster.service.throttle;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.config.TokenThrottleConfig;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TokenThrottleTest {

    private static final String IP = "203.0.113.10";
    private static final String CLIENT = "c-12345678";

    private MutableClock clock;
    private TokenThrottleConfig config;
    private TokenThrottleConfig.IpLimit ipLimit;
    private TokenThrottleConfig.PairLimit pairLimit;
    private TokenThrottle throttle;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        ipLimit = mock(TokenThrottleConfig.IpLimit.class);
        pairLimit = mock(TokenThrottleConfig.PairLimit.class);
        config = mock(TokenThrottleConfig.class);
        when(config.ipLimit()).thenReturn(ipLimit);
        when(config.pairLimit()).thenReturn(pairLimit);
        setLimits(100, Duration.ofMinutes(1), 5, Duration.ofMinutes(5));
        throttle = new TokenThrottle(config, clock);
    }

    @Test
    void successReturnsIpUnitAndResetsPair() {
        setLimits(1, Duration.ofMinutes(1), 1, Duration.ofMinutes(5));

        throttle.acquire(IP, CLIENT).success();

        assertDoesNotThrow(() -> throttle.acquire(IP, CLIENT));
    }

    @Test
    void failedAttemptKeepsReservedUnits() {
        setLimits(1, Duration.ofMinutes(1), 10, Duration.ofMinutes(5));

        throttle.acquire(IP, CLIENT);

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(IP, CLIENT)
        );
        assertEquals(ErrorCode.TOO_MANY_REQUESTS, exception.getCode());
    }

    @Test
    void refundReturnsBothCounters() {
        setLimits(1, Duration.ofMinutes(1), 1, Duration.ofMinutes(5));

        throttle.acquire(IP, CLIENT).refund();

        assertDoesNotThrow(() -> throttle.acquire(IP, CLIENT));
    }

    @Test
    void pairLimitAppliesPerClientAndWhenIpLimitDisabled() {
        setLimits(100, Duration.ofMinutes(1), 1, Duration.ofMinutes(5));
        when(ipLimit.enabled()).thenReturn(false);

        throttle.acquire(IP, CLIENT);
        assertDoesNotThrow(() -> throttle.acquire(IP, "c-87654321"));

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(IP, CLIENT)
        );
        assertEquals(ErrorCode.TOO_MANY_REQUESTS, exception.getCode());
        assertEquals(Duration.ofMinutes(5), exception.getRetryAfter());
    }

    @Test
    void windowShiftAllowsClientAgain() {
        setLimits(100, Duration.ofMinutes(1), 1, Duration.ofMinutes(5));

        throttle.acquire(IP, CLIENT);
        clock.advance(Duration.ofMinutes(2));

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(IP, CLIENT)
        );
        assertEquals(Duration.ofMinutes(3), exception.getRetryAfter());

        clock.advance(Duration.ofMinutes(3));
        assertDoesNotThrow(() -> throttle.acquire(IP, CLIENT));
    }

    @Test
    void rejectsNonPositiveWindowAtStartup() {
        when(ipLimit.enabled()).thenReturn(true);
        when(ipLimit.maxAttempts()).thenReturn(10);
        when(ipLimit.window()).thenReturn(Duration.ofMinutes(1));
        when(pairLimit.maxAttempts()).thenReturn(5);
        when(pairLimit.window()).thenReturn(Duration.ZERO);

        assertThrows(IllegalStateException.class, () -> new TokenThrottle(config, clock));
    }

    private void setLimits(
            int ipAttempts,
            Duration ipWindow,
            int pairAttempts,
            Duration pairWindow
    ) {
        when(ipLimit.enabled()).thenReturn(true);
        when(ipLimit.maxAttempts()).thenReturn(ipAttempts);
        when(ipLimit.window()).thenReturn(ipWindow);
        when(pairLimit.maxAttempts()).thenReturn(pairAttempts);
        when(pairLimit.window()).thenReturn(pairWindow);
    }

    private static final class MutableClock extends Clock {

        private Instant instant;

        private MutableClock(Instant instant) {
            this.instant = instant;
        }

        void advance(Duration duration) {
            instant = instant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}

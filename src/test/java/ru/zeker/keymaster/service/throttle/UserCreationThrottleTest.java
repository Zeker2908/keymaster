package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Ticker;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.config.UserCreationThrottleConfig;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UserCreationThrottleTest {

    private static final UUID ACTOR = UUID.fromString("11111111-1111-1111-1111-111111111111");
    private static final UUID OTHER_ACTOR = UUID.fromString("22222222-2222-2222-2222-222222222222");

    private MutableClock clock;
    private UserCreationThrottleConfig config;
    private UserCreationThrottleConfig.MinuteLimit minuteLimit;
    private UserCreationThrottleConfig.DailyLimit dailyLimit;
    private UserCreationThrottle throttle;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        minuteLimit = mock(UserCreationThrottleConfig.MinuteLimit.class);
        dailyLimit = mock(UserCreationThrottleConfig.DailyLimit.class);

        config = mock(UserCreationThrottleConfig.class);
        when(config.minuteLimit()).thenReturn(minuteLimit);
        when(config.dailyLimit()).thenReturn(dailyLimit);

        setLimits(100, Duration.ofMinutes(1), 100, Duration.ofDays(1));
        throttle = new UserCreationThrottle(config, clock);
    }

    @Test
    void limitsEachActorSeparately() {
        setLimits(1, Duration.ofMinutes(1), 100, Duration.ofDays(1));

        throttle.acquire(ACTOR);

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(ACTOR)
        );
        assertEquals(ErrorCode.TOO_MANY_REQUESTS, exception.getCode());
        assertEquals(Duration.ofMinutes(1), exception.getRetryAfter());

        assertDoesNotThrow(() -> throttle.acquire(OTHER_ACTOR));
    }

    @Test
    void successDoesNotReturnReservedUnits() {
        setLimits(1, Duration.ofMinutes(1), 1, Duration.ofDays(1));

        throttle.acquire(ACTOR).success();

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(ACTOR)
        );
        assertEquals(ErrorCode.TOO_MANY_REQUESTS, exception.getCode());
    }

    @Test
    void refundReturnsBothCounters() {
        setLimits(1, Duration.ofMinutes(1), 1, Duration.ofDays(1));

        throttle.acquire(ACTOR).refund();

        assertDoesNotThrow(() -> throttle.acquire(ACTOR));
    }

    @Test
    void minuteWindowExpiresByClockEvenWhileCacheRetainsEntry() {
        setLimits(1, Duration.ofMinutes(1), 100, Duration.ofDays(1));

        throttle.acquire(ACTOR);
        clock.advance(Duration.ofSeconds(59));

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(ACTOR)
        );
        assertEquals(Duration.ofSeconds(1), exception.getRetryAfter());

        clock.advance(Duration.ofSeconds(1));

        assertDoesNotThrow(() -> throttle.acquire(ACTOR));
    }

    @Test
    void dailyWindowIsEnforcedAndRetainedForAtLeastOneDay() {
        setLimits(100, Duration.ofMinutes(1), 1, Duration.ofDays(1));

        MutableTicker ticker = new MutableTicker();
        throttle = new UserCreationThrottle(config, clock, ticker);

        throttle.acquire(ACTOR);

        clock.advance(Duration.ofHours(23));
        ticker.advance(Duration.ofHours(23));

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(ACTOR)
        );
        assertEquals(ErrorCode.TOO_MANY_REQUESTS, exception.getCode());
        assertEquals(Duration.ofHours(1), exception.getRetryAfter());

        clock.advance(Duration.ofHours(1));
        ticker.advance(Duration.ofHours(1));

        assertDoesNotThrow(() -> throttle.acquire(ACTOR));
    }

    @Test
    void dailyLimitIsIndependentOfMinuteLimit() {
        setLimits(100, Duration.ofMinutes(1), 2, Duration.ofDays(1));

        throttle.acquire(ACTOR);
        throttle.acquire(ACTOR);

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(ACTOR)
        );
        assertEquals(Duration.ofDays(1), exception.getRetryAfter());
    }

    @Test
    void rejectsNonPositiveWindowAtStartup() {
        when(minuteLimit.maxAttempts()).thenReturn(1);
        when(minuteLimit.window()).thenReturn(Duration.ZERO);
        when(dailyLimit.maxAttempts()).thenReturn(1);
        when(dailyLimit.window()).thenReturn(Duration.ofDays(1));

        assertThrows(IllegalStateException.class, () -> new UserCreationThrottle(config, clock));
    }

    private void setLimits(int minuteAttempts, Duration minuteWindow, int dailyAttempts, Duration dailyWindow) {
        when(minuteLimit.maxAttempts()).thenReturn(minuteAttempts);
        when(minuteLimit.window()).thenReturn(minuteWindow);
        when(dailyLimit.maxAttempts()).thenReturn(dailyAttempts);
        when(dailyLimit.window()).thenReturn(dailyWindow);
    }

    private static final class MutableTicker implements Ticker {

        private long nanos;

        @Override
        public long read() {
            return nanos;
        }

        void advance(Duration duration) {
            nanos += duration.toNanos();
        }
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

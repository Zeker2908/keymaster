package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Ticker;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.config.TotpConfig;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TotpThrottleTest {

    private static final String IP = "203.0.113.10";
    private static final String OTHER_IP = "198.51.100.20";
    private static final String LOGIN = "alice";

    private TotpConfig.Throttle config;
    private TotpConfig.IpLimit ipLimit;
    private TotpConfig.UserLimit userLimit;
    private TotpConfig.PairLimit pairLimit;
    private TotpThrottle throttle;
    private final Clock clock = Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);

    @BeforeEach
    void setUp() {
        ipLimit = mock(TotpConfig.IpLimit.class);
        userLimit = mock(TotpConfig.UserLimit.class);
        pairLimit = mock(TotpConfig.PairLimit.class);
        config = mock(TotpConfig.Throttle.class);
        when(config.ipLimit()).thenReturn(ipLimit);
        when(config.userLimit()).thenReturn(userLimit);
        when(config.pairLimit()).thenReturn(pairLimit);

        setLimits(100, Duration.ofMinutes(1), 100, Duration.ofMinutes(5), 100, Duration.ofMinutes(5));
        throttle = new TotpThrottle(config, clock, Ticker.systemTicker());
    }

    @Test
    void rejectsPairAfterLimitAndReportsRetryAfter() {
        setLimits(100, Duration.ofMinutes(1), 100, Duration.ofMinutes(5), 2, Duration.ofMinutes(5));

        throttle.acquire(IP, LOGIN);
        throttle.acquire(IP, LOGIN);

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(IP, LOGIN)
        );

        assertEquals(ErrorCode.TOO_MANY_REQUESTS, exception.getCode());
        assertEquals(Duration.ofMinutes(5), exception.getRetryAfter());
    }

    @Test
    void successResetsUserAndPairAttempts() {
        setLimits(100, Duration.ofMinutes(1), 1, Duration.ofMinutes(5), 1, Duration.ofMinutes(5));

        throttle.acquire(IP, LOGIN).success();

        assertDoesNotThrow(() -> throttle.acquire(IP, LOGIN));
    }

    @Test
    void differentLoginIsIndependentWithinIpLimit() {
        setLimits(100, Duration.ofMinutes(1), 100, Duration.ofMinutes(5), 1, Duration.ofMinutes(5));

        throttle.acquire(IP, LOGIN);
        assertDoesNotThrow(() -> throttle.acquire(IP, "bob"));
    }

    @Test
    void ipLimitCoversDifferentUsersWhenPairAndUserArePerLogin() {
        setLimits(2, Duration.ofMinutes(1), 100, Duration.ofMinutes(5), 100, Duration.ofMinutes(5));

        throttle.acquire(IP, LOGIN);
        throttle.acquire(IP, "bob");

        KeyMasterException exception = assertThrows(
                KeyMasterException.class,
                () -> throttle.acquire(IP, "carol")
        );
        assertEquals(ErrorCode.TOO_MANY_REQUESTS, exception.getCode());

        assertDoesNotThrow(() -> throttle.acquire(OTHER_IP, "carol"));
    }

    @Test
    void failedCodeConsumesPairAttemptWhileRefundDoesNot() {
        setLimits(100, Duration.ofMinutes(1), 100, Duration.ofMinutes(5), 1, Duration.ofMinutes(5));

        throttle.acquire(IP, LOGIN);
        assertThrows(KeyMasterException.class, () -> throttle.acquire(IP, LOGIN));

        TotpThrottle other = new TotpThrottle(config, clock, Ticker.systemTicker());
        other.acquire(IP, LOGIN).refund();
        assertDoesNotThrow(() -> other.acquire(IP, LOGIN));
    }

    private void setLimits(
            int ipMax,
            Duration ipWindow,
            int userMax,
            Duration userWindow,
            int pairMax,
            Duration pairWindow
    ) {
        when(ipLimit.enabled()).thenReturn(true);
        when(ipLimit.maxAttempts()).thenReturn(ipMax);
        when(ipLimit.window()).thenReturn(ipWindow);
        when(userLimit.maxAttempts()).thenReturn(userMax);
        when(userLimit.window()).thenReturn(userWindow);
        when(pairLimit.maxAttempts()).thenReturn(pairMax);
        when(pairLimit.window()).thenReturn(pairWindow);
    }
}

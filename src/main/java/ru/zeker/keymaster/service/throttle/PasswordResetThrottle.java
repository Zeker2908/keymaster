package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Ticker;
import io.quarkus.runtime.Startup;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import ru.zeker.keymaster.config.PasswordResetThrottleConfig;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

@Startup
@ApplicationScoped
public class PasswordResetThrottle {

    private static final int MINUTE_DIMENSION = 0;
    private static final int DAILY_DIMENSION = 1;

    private final PasswordResetThrottleConfig config;
    private final WindowThrottle throttle;

    @Inject
    public PasswordResetThrottle(PasswordResetThrottleConfig config, Clock clock) {
        this(config, clock, Ticker.systemTicker());
    }

    PasswordResetThrottle(PasswordResetThrottleConfig config, Clock clock, Ticker ticker) {
        this.config = config;
        this.throttle = new WindowThrottle(
                "Password reset throttle",
                clock,
                ticker,
                List.of(
                        new WindowThrottle.DimensionSpec("minute-limit.window", config.minuteLimit().window()),
                        new WindowThrottle.DimensionSpec("daily-limit.window", config.dailyLimit().window())
                )
        );
    }

    public ThrottleTicket acquire(UUID actorId) {
        String key = actorId.toString();

        return throttle.acquire(List.of(
                WindowThrottle.Attempt.keep(
                        MINUTE_DIMENSION,
                        key,
                        config.minuteLimit().maxAttempts(),
                        config.minuteLimit().window()
                ),
                WindowThrottle.Attempt.keep(
                        DAILY_DIMENSION,
                        key,
                        config.dailyLimit().maxAttempts(),
                        config.dailyLimit().window()
                )
        ));
    }
}

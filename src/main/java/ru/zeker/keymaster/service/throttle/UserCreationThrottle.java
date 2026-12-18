package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Ticker;
import io.quarkus.runtime.Startup;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import ru.zeker.keymaster.config.UserCreationThrottleConfig;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

/**
 * Ограничивает создание пользователей не-админами по {@code X-User-Id}.
 *
 * <p>Счётчики расходуются до хэширования пароля и не сбрасываются при успехе.
 * Возврат единицы нужен только при инфраструктурных ошибках (503).</p>
 */
@Startup
@ApplicationScoped
public class UserCreationThrottle {

    private static final int MINUTE_DIMENSION = 0;
    private static final int DAILY_DIMENSION = 1;

    private final UserCreationThrottleConfig config;
    private final WindowThrottle throttle;

    @Inject
    public UserCreationThrottle(UserCreationThrottleConfig config, Clock clock) {
        this(config, clock, Ticker.systemTicker());
    }

    UserCreationThrottle(UserCreationThrottleConfig config, Clock clock, Ticker ticker) {
        this.config = config;
        this.throttle = new WindowThrottle(
                "User creation throttle",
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

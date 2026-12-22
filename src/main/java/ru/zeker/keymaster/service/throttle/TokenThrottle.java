package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Ticker;
import io.quarkus.runtime.Startup;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import ru.zeker.keymaster.config.TokenThrottleConfig;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

@Startup
@ApplicationScoped
public class TokenThrottle {

    private static final int IP_DIMENSION = 0;
    private static final int PAIR_DIMENSION = 1;

    private final TokenThrottleConfig config;
    private final WindowThrottle throttle;

    @Inject
    public TokenThrottle(TokenThrottleConfig config, Clock clock) {
        this(config, clock, Ticker.systemTicker());
    }

    public TokenThrottle(TokenThrottleConfig config, Clock clock, Ticker ticker) {
        this.config = config;
        this.throttle = new WindowThrottle(
                "Token throttle",
                clock,
                ticker,
                List.of(
                        new WindowThrottle.DimensionSpec("ip-limit.window", config.ipLimit().window()),
                        new WindowThrottle.DimensionSpec("pair-limit.window", config.pairLimit().window())
                )
        );
    }

    public ThrottleTicket acquire(String rawIp, String clientId) {
        String ipKey = WindowThrottle.normalizeIp(rawIp);
        boolean hasIp = ipKey != null;

        if (config.ipLimit().enabled() && !hasIp) {
            throttle.warnMissingIp();
        }

        String clientKey = Secrets.sha256Hex(clientId);

        List<WindowThrottle.Attempt> attempts = new ArrayList<>(2);
        if (hasIp && config.ipLimit().enabled()) {
            attempts.add(WindowThrottle.Attempt.decrement(
                    IP_DIMENSION,
                    ipKey,
                    config.ipLimit().maxAttempts(),
                    config.ipLimit().window()
            ));
        }

        if (hasIp) {
            attempts.add(WindowThrottle.Attempt.reset(
                    PAIR_DIMENSION,
                    new WindowThrottle.PairKey(ipKey, clientKey),
                    config.pairLimit().maxAttempts(),
                    config.pairLimit().window()
            ));
        }

        return throttle.acquire(attempts);
    }
}

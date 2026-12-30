package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Ticker;
import io.quarkus.runtime.Startup;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import ru.zeker.keymaster.config.TotpConfig;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.LoginNormalizer;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

@Startup
@ApplicationScoped
public class TotpThrottle {

    private static final int IP_DIMENSION = 0;
    private static final int USER_DIMENSION = 1;
    private static final int PAIR_DIMENSION = 2;

    private final TotpConfig.Throttle config;
    private final WindowThrottle throttle;

    @Inject
    public TotpThrottle(TotpConfig config, Clock clock) {
        this(config.throttle(), clock, Ticker.systemTicker());
    }

    TotpThrottle(TotpConfig.Throttle config, Clock clock, Ticker ticker) {
        this.config = config;
        this.throttle = new WindowThrottle(
                "TOTP throttle",
                clock,
                ticker,
                List.of(
                        new WindowThrottle.DimensionSpec("ip-limit.window", config.ipLimit().window()),
                        new WindowThrottle.DimensionSpec("user-limit.window", config.userLimit().window()),
                        new WindowThrottle.DimensionSpec("pair-limit.window", config.pairLimit().window())
                )
        );
    }

    public ThrottleTicket acquire(String rawIp, String rawLogin) {
        String ipKey = WindowThrottle.normalizeIp(rawIp);
        boolean hasIp = ipKey != null;
        boolean ipCounted = hasIp && config.ipLimit().enabled();

        if (config.ipLimit().enabled() && !hasIp) {
            throttle.warnMissingIp();
        }

        String userKey = LoginNormalizer.normalize(rawLogin);
        if (userKey != null) {
            userKey = Secrets.sha256Hex(userKey);
        }

        if (userKey == null) {
            if (ipCounted) {
                throttle.acquire(List.of(WindowThrottle.Attempt.decrement(
                        IP_DIMENSION,
                        ipKey,
                        config.ipLimit().maxAttempts(),
                        config.ipLimit().window()
                )));
            }
            throw new KeyMasterException(ErrorCode.INVALID_TOTP_CODE);
        }

        List<WindowThrottle.Attempt> attempts = new ArrayList<>(3);
        if (ipCounted) {
            attempts.add(WindowThrottle.Attempt.decrement(
                    IP_DIMENSION,
                    ipKey,
                    config.ipLimit().maxAttempts(),
                    config.ipLimit().window()
            ));
        }

        attempts.add(WindowThrottle.Attempt.reset(
                USER_DIMENSION,
                userKey,
                config.userLimit().maxAttempts(),
                config.userLimit().window()
        ));

        if (hasIp) {
            attempts.add(WindowThrottle.Attempt.reset(
                    PAIR_DIMENSION,
                    new WindowThrottle.PairKey(ipKey, userKey),
                    config.pairLimit().maxAttempts(),
                    config.pairLimit().window()
            ));
        }

        return throttle.acquire(attempts);
    }
}

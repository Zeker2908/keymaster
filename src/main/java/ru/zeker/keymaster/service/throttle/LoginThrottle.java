package ru.zeker.keymaster.service.throttle;

import com.github.benmanes.caffeine.cache.Ticker;
import io.quarkus.runtime.Startup;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import ru.zeker.keymaster.config.LoginThrottleConfig;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.LoginNormalizer;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

@Startup
@ApplicationScoped
public class LoginThrottle {

    private static final int IP_DIMENSION = 0;
    private static final int LOGIN_DIMENSION = 1;
    private static final int PAIR_DIMENSION = 2;

    private final LoginThrottleConfig config;
    private final WindowThrottle throttle;

    @Inject
    public LoginThrottle(LoginThrottleConfig config, Clock clock) {
        this(config, clock, Ticker.systemTicker());
    }

    LoginThrottle(LoginThrottleConfig config, Clock clock, Ticker ticker) {
        this.config = config;
        this.throttle = new WindowThrottle(
                "Login throttle",
                clock,
                ticker,
                List.of(
                        new WindowThrottle.DimensionSpec("ip-limit.window", config.ipLimit().window()),
                        new WindowThrottle.DimensionSpec("login-limit.window", config.loginLimit().window()),
                        new WindowThrottle.DimensionSpec("pair-limit.window", config.pairLimit().window())
                )
        );
    }

    /**
     * Резервирует одну попытку входа. Резервирование выполняется до проверки пароля,
     * чтобы параллельные запросы не могли одновременно увидеть пустой счётчик
     * и превысить установленный лимит.
     *
     * @throws KeyMasterException с кодом 429, если превышен любой из лимитов,
     *                            или с кодом 401, если логин имеет недопустимый формат
     *                            (такие попытки учитываются только в счётчике IP).
     */
    public ThrottleTicket acquire(String rawIp, String rawLogin) {
        String ipKey = WindowThrottle.normalizeIp(rawIp);
        boolean hasIp = ipKey != null;
        boolean ipCounted = hasIp && config.ipLimit().enabled();

        if (config.ipLimit().enabled() && !hasIp) {
            throttle.warnMissingIp();
        }

        String loginKey = LoginNormalizer.normalize(rawLogin);
        if (loginKey != null) {
            loginKey = Secrets.sha256Hex(loginKey);
        }

        if (loginKey == null) {
            if (ipCounted) {
                throttle.acquire(List.of(WindowThrottle.Attempt.decrement(
                        IP_DIMENSION,
                        ipKey,
                        config.ipLimit().maxAttempts(),
                        config.ipLimit().window()
                )));
            }
            throw new KeyMasterException(ErrorCode.INVALID_CREDENTIALS);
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
                LOGIN_DIMENSION,
                loginKey,
                config.loginLimit().maxAttempts(),
                config.loginLimit().window()
        ));

        if (hasIp) {
            attempts.add(WindowThrottle.Attempt.reset(
                    PAIR_DIMENSION,
                    new WindowThrottle.PairKey(ipKey, loginKey),
                    config.pairLimit().maxAttempts(),
                    config.pairLimit().window()
            ));
        }

        return throttle.acquire(attempts);
    }
}

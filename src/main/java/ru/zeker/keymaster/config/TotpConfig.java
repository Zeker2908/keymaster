package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

import java.time.Duration;

@ConfigMapping(prefix = "keymaster.auth.totp")
public interface TotpConfig {

    @NotBlank
    String issuer();

    @NotNull
    Duration challengeTtl();

    @NotNull
    Duration cleanupInterval();

    @Positive
    int maxAttempts();

    @Positive
    @Max(50)
    int recoveryCodes();

    @Min(0)
    @Max(2)
    int windowSteps();

    @Valid
    Throttle throttle();

    interface Throttle {
        @Valid
        IpLimit ipLimit();

        @Valid
        UserLimit userLimit();

        @Valid
        PairLimit pairLimit();
    }

    interface IpLimit {
        boolean enabled();

        @Positive
        int maxAttempts();

        @NotNull
        Duration window();
    }

    interface UserLimit {
        @Positive
        int maxAttempts();

        @NotNull
        Duration window();
    }

    interface PairLimit {
        @Positive
        int maxAttempts();

        @NotNull
        Duration window();
    }
}

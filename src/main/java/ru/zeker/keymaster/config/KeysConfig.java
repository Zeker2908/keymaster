package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import jakarta.validation.constraints.NotBlank;

import java.time.Duration;

@ConfigMapping(prefix = "keymaster.keys")
public interface KeysConfig {

    Duration jwksPollInterval();

    Duration leeway();

    Duration maxAccessTtl();

    Duration rotationPeriod();

    Duration rotationTolerance();

    Duration rotationCheckInterval();

    Duration rotationInitialDelay();

    boolean rotationSchedulerEnabled();

    Duration retention();

    Duration purgeInterval();

    Duration purgeInitialDelay();

    boolean purgeSchedulerEnabled();

    Duration masterKeyReencryptInterval();

    Duration masterKeyReencryptInitialDelay();

    boolean masterKeyReencryptSchedulerEnabled();

    @NotBlank
    String masterKeys();
}

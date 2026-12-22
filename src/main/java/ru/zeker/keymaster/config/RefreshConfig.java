package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

import java.time.Duration;

@ConfigMapping(prefix = "keymaster.auth.refresh")
public interface RefreshConfig {

    @NotNull
    Duration ttl();

    @NotNull
    Duration absoluteTtl();

    @Positive
    Integer maxSessions();
}

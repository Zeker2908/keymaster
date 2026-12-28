package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

import java.time.Duration;

@ConfigMapping(prefix = "keymaster.admin-ui")
public interface AdminUiConfig {

    @WithDefault("false")
    boolean enabled();

    @NotBlank
    @WithDefault("127.0.0.1")
    String host();

    @Min(0)
    @Max(65535)
    @WithDefault("8083")
    int port();

    @NotNull
    @WithDefault("PT12H")
    Duration sessionTtl();

    @Positive
    @WithDefault("1000")
    int maxSessions();

    @NotNull
    @WithDefault("PT1M")
    Duration cleanupInterval();

    @NotNull
    @WithDefault("PT1M")
    Duration accessRefreshLeeway();

    @NotBlank
    @WithDefault("__Host-km_admin")
    String cookieName();
}

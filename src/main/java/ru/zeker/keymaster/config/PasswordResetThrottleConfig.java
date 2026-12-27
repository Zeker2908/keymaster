package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

import java.time.Duration;

@ConfigMapping(prefix = "keymaster.admin.password-reset-limit")
public interface PasswordResetThrottleConfig {

    @Valid
    MinuteLimit minuteLimit();

    @Valid
    DailyLimit dailyLimit();

    interface MinuteLimit {
        @Positive
        int maxAttempts();

        @NotNull
        Duration window();
    }

    interface DailyLimit {
        @Positive
        int maxAttempts();

        @NotNull
        Duration window();
    }
}

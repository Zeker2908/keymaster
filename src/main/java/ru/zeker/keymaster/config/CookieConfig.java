package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.ws.rs.core.NewCookie;

@ConfigMapping(prefix = "keymaster.auth.cookie")
public interface CookieConfig {

    @NotBlank
    String name();

    @NotNull
    Boolean secure();

    @NotNull
    NewCookie.SameSite sameSite();
}

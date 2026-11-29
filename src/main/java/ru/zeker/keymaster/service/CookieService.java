package ru.zeker.keymaster.service;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.NewCookie;
import ru.zeker.keymaster.config.CookieConfig;

import java.util.Optional;

@ApplicationScoped
public class CookieService {

    private final String name;
    private final NewCookie.SameSite sameSite;
    private final boolean secure;

    public CookieService(CookieConfig config) {
        this.name = config.name();
        this.sameSite = config.sameSite();
        this.secure = config.secure();
    }

    public NewCookie refreshToken(String refreshToken) {
        return new NewCookie.Builder(name)
                .sameSite(sameSite)
                .httpOnly(true)
                .secure(secure)
                .value(refreshToken)
                .build();
    }

    public Optional<String> refreshToken(HttpHeaders headers) {
        Cookie cookie = headers.getCookies().get(name);

        if (cookie == null || cookie.getValue() == null || cookie.getValue().isBlank()) {
            return Optional.empty();
        }

        return Optional.of(cookie.getValue());
    }
}

package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.time.Duration;

@RegisterForReflection
public record TokensResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        String refreshToken
) {
    public static TokensResponse of(String accessToken, String refreshToken, Duration ttl) {
        return new TokensResponse(
                accessToken,
                "Bearer",
                ttl.toSeconds(),
                refreshToken
        );
    }
}

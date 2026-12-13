package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

import java.time.Duration;

@RegisterForReflection
@Schema(description = "Пара токенов доступа")
public record TokensResponse(
        @Schema(description = "JWT access-токен")
        String accessToken,

        @Schema(description = "Тип токена", example = "Bearer")
        String tokenType,

        @Schema(description = "Время жизни access-токена в секундах", example = "900")
        long expiresIn,

        @Schema(description = "Refresh-токен")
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

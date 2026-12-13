package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Access-токен для web. Refresh-токен передаётся в HttpOnly cookie")
public record WebTokenResponse(
        @Schema(description = "JWT access-токен")
        String accessToken,

        @Schema(description = "Тип токена", example = "Bearer")
        String tokenType,

        @Schema(description = "Время жизни access-токена в секундах", example = "900")
        long expiresIn
) {
    public static WebTokenResponse of(TokensResponse tokensResponse) {
        return new WebTokenResponse(
                tokensResponse.accessToken(),
                tokensResponse.tokenType(),
                tokensResponse.expiresIn()
        );
    }
}

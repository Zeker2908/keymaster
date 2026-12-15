package ru.zeker.keymaster.dto.response;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.quarkus.runtime.annotations.RegisterForReflection;
import lombok.Builder;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Builder(toBuilder = true)
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "Успешный ответ OAuth2 с токенами")
public record OAuth2Response(
        @JsonProperty("access_token")
        @Schema(description = "JWT access-токен")
        String accessToken,

        @JsonProperty("token_type")
        @Schema(description = "Тип токена", example = "Bearer")
        String tokenType,

        @JsonProperty("expires_in")
        @Schema(description = "Время жизни access-токена в секундах", example = "900")
        Long expiresIn,

        @JsonProperty("refresh_token")
        @Schema(description = "Refresh-токен")
        String refreshToken,

        @Schema(description = "Область действия токена", example = "read write")
        String scope
) {

}

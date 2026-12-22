package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

import java.util.UUID;

@RegisterForReflection
@Schema(description = "Новый секрет API-клиента. Возвращается один раз")
public record ClientSecretResponse(
        @Schema(description = "UUID клиента")
        UUID id,

        @Schema(description = "Идентификатор клиента", example = "projecta-backend")
        String clientId,

        @Schema(description = "Новый секрет клиента", format = "password")
        String clientSecret
) {
}

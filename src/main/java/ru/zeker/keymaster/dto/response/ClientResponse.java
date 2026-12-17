package ru.zeker.keymaster.dto.response;

import com.fasterxml.jackson.annotation.JsonFormat;
import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Patterns;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.PrincipalStatus;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@RegisterForReflection
@Schema(description = "API-клиент. Секрет возвращается только при создании и ротации")
public record ClientResponse(
        @Schema(description = "UUID клиента")
        UUID id,

        @Schema(description = "Идентификатор клиента", example = "projecta-backend")
        String clientId,

        @Schema(description = "Тип принципала", example = "CLIENT")
        PrincipalKind kind,

        @Schema(description = "Статус", example = "ACTIVE")
        PrincipalStatus status,

        @Schema(description = "Роли клиента")
        List<RoleResponse> roles,

        @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = Patterns.TIME_FORMAT, timezone = "UTC")
        @Schema(description = "Дата создания в UTC", example = "2026-01-01T00:00:00Z")
        Instant createdAt,

        @Schema(description = "Секрет клиента, возвращается один раз", format = "password")
        String clientSecret
) {
    public ClientResponse {
        roles = roles == null ? List.of() : List.copyOf(roles);
    }
}

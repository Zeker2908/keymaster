package ru.zeker.keymaster.dto.response;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.fasterxml.jackson.annotation.JsonInclude;
import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Patterns;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.PrincipalStatus;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@RegisterForReflection
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "Принципал: пользователь или API-клиент")
public record PrincipalResponse(
        @Schema(description = "UUID принципала")
        UUID id,

        @Schema(description = "Логин пользователя или идентификатор API-клиента", example = "jane.doe")
        String login,

        @Schema(description = "Тип принципала", example = "USER")
        PrincipalKind kind,

        @Schema(description = "Статус", example = "ACTIVE")
        PrincipalStatus status,

        @Schema(description = "Роли принципала")
        List<RoleResponse> roles,

        @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = Patterns.TIME_FORMAT, timezone = "UTC")
        @Schema(description = "Дата создания в UTC", example = "2026-01-01T00:00:00Z")
        Instant createdAt
) {
    public PrincipalResponse {
        roles = roles == null ? List.of() : List.copyOf(roles);
    }
}

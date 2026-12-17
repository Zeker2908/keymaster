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
@Schema(description = "Пользователь")
public record UserResponse(
        @Schema(description = "UUID пользователя")
        UUID id,

        @Schema(description = "Логин", example = "jane.doe")
        String login,

        @Schema(description = "Тип принципала", example = "USER")
        PrincipalKind kind,

        @Schema(description = "Статус", example = "ACTIVE")
        PrincipalStatus status,

        @Schema(description = "Роли пользователя")
        List<RoleResponse> roles,

        @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = Patterns.TIME_FORMAT, timezone = "UTC")
        @Schema(description = "Дата создания в UTC", example = "2026-01-01T00:00:00Z")
        Instant createdAt
) {
    public UserResponse {
        roles = roles == null ? List.of() : List.copyOf(roles);
    }
}

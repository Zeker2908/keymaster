package ru.zeker.keymaster.dto.response;

import com.fasterxml.jackson.annotation.JsonFormat;
import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Patterns;

import java.time.Instant;
import java.util.UUID;

@RegisterForReflection
@Schema(description = "Подробная информация о роли")
public record RoleDetailsResponse(
        @Schema(description = "UUID роли")
        UUID id,

        @Schema(description = "Имя роли", example = "projecta:user")
        String name,

        @Schema(description = "Описание роли", example = "Пользователь проекта A")
        String description,

        @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = Patterns.TIME_FORMAT, timezone = "UTC")
        @Schema(description = "Дата создания в UTC", example = "2026-01-01T00:00:00Z")
        Instant createdAt
) {
}

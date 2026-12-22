package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

import java.util.UUID;

@RegisterForReflection
@Schema(description = "Правило доступа")
public record RuleResponse(
        @Schema(description = "UUID правила")
        UUID id,

        @Schema(description = "HTTP-метод или '*'", example = "GET")
        String method,

        @Schema(description = "Шаблон пути", example = "/api/keymaster/v1/admin/**")
        String path,

        @Schema(description = "Имя микросервиса", example = "keymaster")
        String service,

        @Schema(description = "Системное правило: нельзя изменить или удалить через API")
        boolean system
) {
}

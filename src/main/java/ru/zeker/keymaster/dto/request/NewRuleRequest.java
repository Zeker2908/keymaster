package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Новое правило доступа")
public record NewRuleRequest(
        @Schema(description = "HTTP-метод или '*'", example = "GET")
        String method,

        @Schema(description = "Шаблон пути", example = "/api/keymaster/v1/admin/**")
        String path,

        @Schema(description = "Имя микросервиса", example = "keymaster")
        String service
) {
}

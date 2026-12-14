package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

/**
 * Правило в формате контракта гейтвея: ровно два поля, без id и system.
 */
@RegisterForReflection
@Schema(description = "Правило в формате гейтвея")
public record GatewayRule(
        @Schema(description = "HTTP-метод или '*'", example = "GET")
        String method,

        @Schema(description = "Шаблон пути", example = "/api/keymaster/v1/admin/**")
        String path
) {
}

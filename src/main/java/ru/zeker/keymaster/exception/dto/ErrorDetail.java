package ru.zeker.keymaster.exception.dto;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Деталь ошибки запроса")
public record ErrorDetail(
        @Schema(description = "Поле запроса", example = "login")
        String field,

        @Schema(description = "Описание ошибки", example = "must not be blank")
        String message
) {
}

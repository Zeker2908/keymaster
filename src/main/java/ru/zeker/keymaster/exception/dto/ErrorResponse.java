package ru.zeker.keymaster.exception.dto;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

import java.time.Instant;
import java.util.List;

@RegisterForReflection
@Schema(description = "Ответ с ошибкой")
public record ErrorResponse(
        @Schema(description = "Время ошибки")
        Instant timestamp,

        @Schema(description = "HTTP-статус", example = "400")
        int status,

        @Schema(description = "Код ошибки", example = "VALIDATION_FAILED")
        String error,

        @Schema(description = "Сообщение об ошибке")
        String message,

        @Schema(description = "Путь запроса", example = "/api/keymaster/v1/auth/login")
        String path,

        @Schema(description = "Детали ошибки")
        List<ErrorDetail> details,

        @Schema(description = "Идентификатор запроса из заголовка X-Request-Id")
        String requestId
) {
    public ErrorResponse {
        details = details == null ? List.of() : List.copyOf(details);
    }
}

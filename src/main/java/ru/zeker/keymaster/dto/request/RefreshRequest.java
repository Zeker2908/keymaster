package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Запрос обновления пары токенов")
public record RefreshRequest(
        @Schema(description = "Действующий refresh-токен")
        String refreshToken
) {
}

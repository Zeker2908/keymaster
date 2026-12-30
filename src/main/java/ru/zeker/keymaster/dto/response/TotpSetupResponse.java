package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Параметры настройки TOTP")
public record TotpSetupResponse(
        @Schema(description = "Base32-секрет для ручного ввода в аутентификатор")
        String secret,

        @Schema(description = "Ссылка otpauth:// для аутентификатора")
        String otpauthUri
) {
}

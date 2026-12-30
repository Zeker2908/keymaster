package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotEmpty;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Начало настройки TOTP")
public record TotpSetupRequest(
        @NotEmpty
        @Schema(description = "Текущий пароль пользователя", implementation = String.class, format = "password")
        char[] password
) {

    @Override
    public String toString() {
        return "TotpSetupRequest[password=***]";
    }
}

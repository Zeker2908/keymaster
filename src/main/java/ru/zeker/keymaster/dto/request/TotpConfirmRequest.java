package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotEmpty;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Подтверждение настройки TOTP первым кодом")
public record TotpConfirmRequest(
        @NotEmpty
        @Schema(description = "Код TOTP (6 цифр)", implementation = String.class, format = "password")
        char[] code
) {

    @Override
    public String toString() {
        return "TotpConfirmRequest[code=***]";
    }
}

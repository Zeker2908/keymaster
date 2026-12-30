package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Отключение TOTP пользователем")
public record TotpDisableRequest(
        @NotEmpty
        @Schema(description = "Текущий пароль пользователя", implementation = String.class, format = "password")
        char[] password,

        @NotBlank
        @Schema(description = "Код TOTP или код восстановления", implementation = String.class, format = "password")
        String code
) {

    @Override
    public String toString() {
        return "TotpDisableRequest[password=***, code=***]";
    }
}

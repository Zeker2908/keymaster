package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Второй шаг входа: одноразовый код TOTP или код восстановления")
public record TotpLoginRequest(
        @NotBlank
        @Size(max = 128)
        @Schema(description = "Идентификатор login challenge из первого шага")
        String challengeId,

        @NotEmpty
        @Schema(description = "Код TOTP (6 цифр) или код восстановления", implementation = String.class, format = "password")
        char[] code
) {

    @Override
    public String toString() {
        return "TotpLoginRequest[challengeId=***, code=***]";
    }
}

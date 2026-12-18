package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotEmpty;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Запрос сброса пароля администратором")
public record AdminResetPasswordRequest(
        @NotEmpty
        @Schema(description = "Новый пароль", implementation = String.class, format = "password")
        char[] newPassword
) {

    @Override
    public String toString() {
        return "AdminResetPasswordRequest[newPassword=***]";
    }
}

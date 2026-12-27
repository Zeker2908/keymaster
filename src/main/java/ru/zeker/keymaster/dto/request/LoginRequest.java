package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Patterns;

@RegisterForReflection
@Schema(description = "Учётные данные для входа")
public record LoginRequest(
        @NotBlank
        @Size(max = Patterns.LOGIN_MAX_LENGTH)
        @Schema(description = "Логин пользователя (до 64 символов)", example = "admin")
        String login,

        @Schema(description = "Пароль", implementation = String.class, format = "password")
        char[] password
) {

    @Override
    public String toString() {
        return "LoginRequest[login=" + login + ", password=***]";
    }
}

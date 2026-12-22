package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Patterns;

import java.util.List;

@RegisterForReflection
@Schema(description = "Запрос создания пользователя")
public record NewUserRequest(
        @NotBlank
        @Size(min = 3, max = 32)
        @Pattern(regexp = Patterns.LOGIN)
        @Schema(description = "Логин: 3–32 символа, строчные латинские буквы, цифры, '.', '_' или '-'",
                example = "jane.doe")
        String login,

        @NotEmpty
        @Size(max = 128)
        @Schema(description = "Пароль длиной до 128 символов",
                implementation = String.class, format = "password")
        char[] password,

        @Schema(description = "Дополнительные роли пользователя. Роль account назначается автоматически",
                example = "[\"projecta.user\"]")
        List<@NotBlank @Pattern(regexp = Patterns.ROLE_NAME) String> roles
) {

    @Override
    public String toString() {
        return "NewUserRequest[login=" + login + ", password=***, roles=" + roles + "]";
    }
}

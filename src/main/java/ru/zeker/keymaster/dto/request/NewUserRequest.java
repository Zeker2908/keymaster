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
        @Size(min = Patterns.LOGIN_MIN_LENGTH, max = Patterns.LOGIN_MAX_LENGTH)
        @Pattern(regexp = Patterns.LOGIN)
        @Schema(description = "Логин: 3–64 символа, строчные латинские буквы, цифры, '.', '_' или '-'. "
                + "Рекомендуется проектный формат <project>.<local-id>",
                example = "shop.8f14e45f-ea9b-4f7c-9d39-1a2b3c4d5e6f")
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

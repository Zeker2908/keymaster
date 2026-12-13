package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Patterns;

@RegisterForReflection
@Schema(description = "Запрос создания роли")
public record NewRoleRequest(
        @NotBlank
        @Pattern(regexp = Patterns.ROLE_NAME)
        @Schema(description = "Имя роли: 1–64 символа, строчные латинские буквы, цифры, '.', '_', ':' или '-'",
                example = "projecta:user")
        String name,

        @NotBlank
        @Size(max = 1024)
        @Schema(description = "Описание роли", example = "Пользователь проекта A")
        String description
) {
}

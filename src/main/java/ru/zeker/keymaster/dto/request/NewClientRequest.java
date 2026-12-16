package ru.zeker.keymaster.dto.request;

import com.fasterxml.jackson.annotation.JsonAlias;
import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Patterns;

import java.util.List;

@RegisterForReflection
@Schema(description = "Запрос создания API-клиента")
public record NewClientRequest(
        @NotBlank
        @Size(min = 3, max = 32)
        @Pattern(regexp = Patterns.LOGIN)
        @JsonAlias("name")
        @Schema(description = "Идентификатор клиента: 3–32 символа, строчные латинские буквы, цифры, '.', '_' или '-'",
                example = "projecta-backend")
        String clientId,

        @Schema(description = "Роли API-клиента", example = "[\"projecta.registrar\"]")
        List<@NotBlank @Pattern(regexp = Patterns.ROLE_NAME) String> roles
) {
}

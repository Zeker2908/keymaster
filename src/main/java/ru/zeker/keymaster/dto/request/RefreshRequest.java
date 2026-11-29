package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import ru.zeker.keymaster.domain.Patterns;

@RegisterForReflection
public record RefreshRequest(
        @NotBlank
        @Pattern(regexp = Patterns.REFRESH_TOKEN)
        String refreshToken
) {
}

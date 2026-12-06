package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.validation.constraints.NotEmpty;

@RegisterForReflection
public record ResetPasswordRequest(
        @NotEmpty
        char[] oldPassword,

        @NotEmpty
        char[] newPassword
) {
}

package ru.zeker.keymaster.admin.session;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public record AdminSessionSecrets(
        String accessToken,
        String refreshToken,
        String csrfToken
) {
    @Override
    public String toString() {
        return "AdminSessionSecrets[redacted]";
    }
}

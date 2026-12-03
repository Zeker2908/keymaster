package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public record RefreshRequest(
        String refreshToken
) {
}

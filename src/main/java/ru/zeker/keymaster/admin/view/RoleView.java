package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.time.Instant;
import java.util.UUID;

@RegisterForReflection
public record RoleView(
        UUID id,
        String name,
        String description,
        Instant createdAt,
        boolean protectedRole,
        boolean admin,
        boolean account
) {
}

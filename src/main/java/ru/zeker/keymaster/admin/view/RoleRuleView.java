package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.time.Instant;
import java.util.UUID;

@RegisterForReflection
public record RoleRuleView(
        UUID id,
        String role,
        String service,
        String method,
        String path,
        boolean system,
        Instant createdAt
) {
}

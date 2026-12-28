package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.time.Instant;

@RegisterForReflection
public record AuditLogView(
        Long id,
        Instant at,
        String actorId,
        String action,
        String targetType,
        String targetId,
        String details,
        String requestId
) {
}

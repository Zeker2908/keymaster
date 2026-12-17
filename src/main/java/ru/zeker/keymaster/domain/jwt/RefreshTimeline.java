package ru.zeker.keymaster.domain.jwt;

import io.quarkus.runtime.annotations.RegisterForReflection;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;

import java.time.Instant;
import java.util.Objects;

@Embeddable
@RegisterForReflection
public record RefreshTimeline(

        @Column(name = "issued_at", nullable = false, updatable = false)
        Instant issuedAt,

        @Column(name = "expires_at", nullable = false, updatable = false)
        Instant expiresAt,

        @Column(name = "session_expires_at", nullable = false, updatable = false)
        Instant sessionExpiresAt
) {

    public RefreshTimeline {
        Objects.requireNonNull(sessionExpiresAt, "sessionExpiresAt must not be null");
        Objects.requireNonNull(issuedAt, "issuedAt must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");

        if (issuedAt.isAfter(expiresAt)) {
            throw new IllegalArgumentException("issuedAt must not be after expiresAt");
        }

        if (expiresAt.isAfter(sessionExpiresAt)) {
            throw new IllegalArgumentException("expiresAt must not be after sessionExpiresAt");
        }
    }
}

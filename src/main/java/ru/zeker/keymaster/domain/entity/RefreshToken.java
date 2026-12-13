package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embedded;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.jwt.RefreshTimeline;

import java.time.Instant;
import java.util.UUID;

@Getter
@Setter
@Entity
@Table(name = "refresh_token",
        uniqueConstraints = @UniqueConstraint(name = RefreshToken.HASH_UQ, columnNames = "token_hash"))
public class RefreshToken extends UuidV7Entity {

    public static final String HASH_UQ = "refresh_token_hash_uq";

    @Column(name = "session_id", nullable = false, updatable = false)
    private UUID sessionId;

    @ManyToOne(optional = false, fetch = FetchType.LAZY)
    @JoinColumn(name = "principal_id", nullable = false)
    private Principal principal;

    @Size(min = 32, max = 32)
    @Column(name = "token_hash", nullable = false, updatable = false)
    private byte[] tokenHash;

    @Embedded
    private RefreshTimeline timeline;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "revoked_reason")
    private RevokedReason revokedReason;

}

package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

@Getter
@Setter
@Entity
@Table(name = "admin_session")
public class AdminSessionEntity extends AbstractEntity {

    @Id
    @Column(name = "session_id_hash", nullable = false, updatable = false, length = 64)
    private String id;

    @Column(name = "principal_id", nullable = false, updatable = false)
    private UUID principalId;

    @Column(nullable = false, updatable = false, length = 64)
    private String login;

    @Column(name = "secret_ciphertext", nullable = false)
    private byte[] secretCiphertext;

    @Column(name = "secret_nonce", nullable = false)
    private byte[] secretNonce;

    @Column(name = "master_key_version", nullable = false)
    private int masterKeyVersion;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "last_seen_at", nullable = false)
    private Instant lastSeenAt;

    @Column(name = "access_expires_at", nullable = false)
    private Instant accessExpiresAt;

    @Column(name = "refresh_expires_at", nullable = false)
    private Instant refreshExpiresAt;

    @Column(name = "refresh_absolute_expires_at", nullable = false, updatable = false)
    private Instant refreshAbsoluteExpiresAt;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "flash_type", length = 16)
    private String flashType;

    @Column(name = "flash_message", length = 1000)
    private String flashMessage;
}

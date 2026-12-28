package ru.zeker.keymaster.admin.session;

import ru.zeker.keymaster.admin.view.FlashMessage;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

public final class AdminSession {

    private final String sessionIdHash;
    private final UUID userId;
    private final String login;
    private final String csrfToken;
    private final Instant createdAt;
    private final Instant expiresAt;
    private final Instant refreshAbsoluteExpiresAt;
    private final AtomicLong lastSeenAt;
    private final AtomicReference<CompletableFuture<Void>> refreshInFlight = new AtomicReference<>();
    private final AtomicReference<FlashMessage> flash = new AtomicReference<>();
    private final AtomicBoolean passwordChangePromptPending = new AtomicBoolean(false);

    private volatile List<String> roles;
    private volatile String accessToken;
    private volatile Instant accessExpiresAt;
    private volatile String refreshToken;
    private volatile Instant refreshExpiresAt;

    public AdminSession(
            String sessionIdHash,
            UUID userId,
            String login,
            List<String> roles,
            String accessToken,
            Instant accessExpiresAt,
            String refreshToken,
            Instant refreshExpiresAt,
            Instant refreshAbsoluteExpiresAt,
            Instant expiresAt,
            String csrfToken,
            Instant createdAt
    ) {
        this.sessionIdHash = sessionIdHash;
        this.userId = userId;
        this.login = login;
        this.roles = roles == null ? List.of() : List.copyOf(roles);
        this.accessToken = accessToken;
        this.accessExpiresAt = accessExpiresAt;
        this.refreshToken = refreshToken;
        this.refreshExpiresAt = refreshExpiresAt;
        this.refreshAbsoluteExpiresAt = refreshAbsoluteExpiresAt;
        this.expiresAt = expiresAt;
        this.csrfToken = csrfToken;
        this.createdAt = createdAt;
        this.lastSeenAt = new AtomicLong(createdAt.toEpochMilli());
    }

    public String sessionIdHash() {
        return sessionIdHash;
    }

    public UUID userId() {
        return userId;
    }

    public String login() {
        return login;
    }

    public String csrfToken() {
        return csrfToken;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public Instant refreshAbsoluteExpiresAt() {
        return refreshAbsoluteExpiresAt;
    }

    public Instant lastSeenAt() {
        return Instant.ofEpochMilli(lastSeenAt.get());
    }

    public List<String> roles() {
        return roles;
    }

    public void updateRoles(List<String> roles) {
        this.roles = roles == null ? List.of() : List.copyOf(roles);
    }

    public String accessToken() {
        return accessToken;
    }

    public Instant accessExpiresAt() {
        return accessExpiresAt;
    }

    public String refreshToken() {
        return refreshToken;
    }

    public Instant refreshExpiresAt() {
        return refreshExpiresAt;
    }

    public synchronized void updateTokens(
            String accessToken,
            Instant accessExpiresAt,
            String refreshToken,
            Instant refreshExpiresAt
    ) {
        this.accessToken = accessToken;
        this.accessExpiresAt = accessExpiresAt;
        this.refreshToken = refreshToken;
        this.refreshExpiresAt = refreshExpiresAt;
    }

    public boolean needsAccessRefresh(Instant now, Duration leeway) {
        return !now.plus(leeway).isBefore(accessExpiresAt);
    }

    public boolean isExpired(Instant now) {
        return !now.isBefore(expiresAt) || !now.isBefore(refreshExpiresAt);
    }

    public void touch(Instant now) {
        lastSeenAt.set(now.toEpochMilli());
    }

    public AtomicReference<CompletableFuture<Void>> refreshInFlight() {
        return refreshInFlight;
    }

    public void setFlash(FlashMessage message) {
        flash.set(message);
    }

    public FlashMessage consumeFlash() {
        return flash.getAndSet(null);
    }

    public void markPasswordChangePromptPending() {
        passwordChangePromptPending.set(true);
    }

    public boolean consumePasswordChangePrompt() {
        return passwordChangePromptPending.getAndSet(false);
    }

    @Override
    public String toString() {
        return "AdminSession[userId=" + userId + ", createdAt=" + createdAt + "]";
    }
}

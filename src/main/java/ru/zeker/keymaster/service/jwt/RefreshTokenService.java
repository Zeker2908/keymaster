package ru.zeker.keymaster.service.jwt;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.config.RefreshConfig;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.entity.RefreshToken;
import ru.zeker.keymaster.domain.jwt.RefreshTimeline;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.mapper.RefreshTokenMapper;
import ru.zeker.keymaster.repository.RefreshTokenRepository;
import ru.zeker.keymaster.util.Secrets;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.function.Function;

@Slf4j
@ApplicationScoped
public class RefreshTokenService {

    private static final int TOKEN_BYTES = 32;

    private final Duration ttl;
    private final Duration absoluteTtl;
    private final Integer maxSessions;

    private final SecureRandom random;
    private final RefreshTokenRepository refreshTokens;
    private final RefreshTokenMapper mapper;

    public RefreshTokenService(RefreshConfig config,
                               SecureRandom random,
                               RefreshTokenRepository refreshTokens,
                               RefreshTokenMapper mapper) {
        this.ttl = config.ttl();
        this.absoluteTtl = config.absoluteTtl();

        if (absoluteTtl.compareTo(ttl) < 0) {
            throw new IllegalArgumentException(
                    "Refresh absolute TTL must be greater than or equal to TTL"
            );
        }

        this.maxSessions = config.maxSessions();
        this.random = random;
        this.refreshTokens = refreshTokens;
        this.mapper = mapper;
    }

    public Uni<String> issue(UUID userId, Instant now) {
        log.info("Issuing refresh token for user id={}", userId);

        return Panache.withTransaction(() -> refreshTokens.lockPrincipal(userId)
                .chain(() -> enforceSessionLimit(userId, now))
                .chain(() -> generate(now, userId))
                .invoke(() -> log.info("Refresh token issued for user id={}", userId))
                .onFailure().invoke(e -> log.error("Failed to issue refresh token for user id={}", userId, e)));
    }

    public Uni<Rotation> rotate(String oldToken, Instant now) {
        byte[] hash = Secrets.sha256(oldToken.getBytes(StandardCharsets.UTF_8));

        return Panache.withTransaction(() -> refreshTokens.claimAndGet(hash, now)
                .chain(claimed -> {
                    if (claimed != null) {
                        log.debug("Refresh token claimed, sessionId={}", claimed.getSessionId());
                        return next(claimed, now);
                    }
                    log.debug("Refresh token claim failed, classifying failure");
                    return refreshTokens.findByTokenHash(hash)
                            .chain(existing -> classifyFailure(existing, now));
                })
                .onFailure().invoke(e -> log.error("Refresh token rotation failed", e)));
    }

    public Uni<Void> revoke(String token, RevokedReason reason, Instant now) {
        byte[] hash = Secrets.sha256(token.getBytes(StandardCharsets.UTF_8));

        return Panache.withTransaction(() -> refreshTokens.revoke(hash, reason, now)
                .invoke(updated -> {
                    if (updated == 0) {
                        log.debug("Refresh token already revoked or not found");
                    } else {
                        log.info("Refresh token revoked, reason={}, updated={}", reason, updated);
                    }
                })
                .replaceWithVoid());
    }

    private Uni<Void> enforceSessionLimit(UUID userId, Instant now) {
        return refreshTokens.countLiveSessions(userId, now)
                .chain(count -> {
                    long revokeCount = count - maxSessions + 1;

                    if (revokeCount <= 0) {
                        log.debug("Session limit not reached for userId={}, live={}, max={}",
                                userId, count, maxSessions);
                        return Uni.createFrom().voidItem();
                    }

                    log.info("Session limit reached for userId={}, live={}, max={}, revoking {} oldest",
                            userId, count, maxSessions, revokeCount);

                    return refreshTokens.findOldestLiveSessionIds(userId, now, Math.toIntExact(revokeCount))
                            .chain(sessionIds -> refreshTokens.revokeSessions(
                                    userId, sessionIds, RevokedReason.SESSION_LIMIT, now))
                            .invoke(updated -> log.info(
                                    "Revoked {} refresh tokens for session limit, userId={}", updated, userId))
                            .replaceWithVoid();
                });
    }

    private Uni<Rotation> next(RefreshToken previous, Instant now) {
        UUID sessionId = previous.getSessionId();
        UUID principalId = previous.getPrincipal().getId();

        Instant sessionExpiresAt = previous.getTimeline().sessionExpiresAt();
        Instant expiresAt = min(now.plus(ttl), sessionExpiresAt);

        if (!expiresAt.isAfter(now)) {
            log.info("Refresh token session expired, sessionId={}, principalId={}, sessionExpiresAt={}",
                    sessionId, principalId, sessionExpiresAt);
            return invalid();
        }

        RefreshTimeline timeline = new RefreshTimeline(now, expiresAt, sessionExpiresAt);

        return persistNewToken(hash -> mapper.toNextEntity(previous, hash, timeline))
                .<Rotation>map(token -> new Rotation.Rotated(token, principalId, sessionId))
                .invoke(() -> log.info("Refresh token rotated, sessionId={}, principalId={}",
                        sessionId, principalId));
    }

    private Uni<Rotation> classifyFailure(RefreshToken existing, Instant now) {
        if (existing == null) {
            log.warn("Refresh token not found");
            return invalid();
        }

        UUID sessionId = existing.getSessionId();
        UUID principalId = existing.getPrincipal().getId();

        // использован, но не отозван: reuse detection
        if (existing.getUsedAt() != null && existing.getRevokedAt() == null) {
            log.warn("Refresh token reuse detected, revoking session. sessionId={}, principalId={}, usedAt={}",
                    sessionId, principalId, existing.getUsedAt());

            return refreshTokens.revokeSession(sessionId, RevokedReason.REUSE, now)
                    .invoke(updated -> log.info("Revoked {} tokens of session due to reuse, sessionId={}",
                            updated, sessionId))
                    .replaceWith(new Rotation.Reused(sessionId, principalId));
        }

        if (existing.getRevokedAt() != null) {
            log.info("Refresh token already revoked, sessionId={}, principalId={}, revokedAt={}",
                    sessionId, principalId, existing.getRevokedAt());
        } else {
            log.info("Refresh token expired, sessionId={}, principalId={}",
                    sessionId, principalId);
        }
        return invalid();
    }

    private Uni<String> generate(Instant now, UUID userId) {
        Instant sessionExpiresAt = now.plus(absoluteTtl);
        Instant expiresAt = min(now.plus(ttl), sessionExpiresAt);

        RefreshTimeline timeline = new RefreshTimeline(now, expiresAt, sessionExpiresAt);

        return persistNewToken(hash -> mapper.toEntity(hash, userId, timeline))
                .invoke(() -> log.debug("New refresh token session created for userId={}, sessionExpiresAt={}",
                        userId, sessionExpiresAt));
    }

    private Uni<String> persistNewToken(Function<byte[], RefreshToken> entityFactory) {
        byte[] rawToken = generateTokenBytes();

        try {
            String token = Consts.BASE64_URL_ENCODER.encodeToString(rawToken);
            byte[] hash = Secrets.sha256(token.getBytes(StandardCharsets.UTF_8));

            RefreshToken entity = entityFactory.apply(hash);

            return refreshTokens.persist(entity)
                    .replaceWith(token)
                    .eventually(() -> Secrets.wipe(rawToken));
        } catch (Exception e) {
            log.error("Failed to build refresh token entity", e);
            Secrets.wipe(rawToken);
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INTERNAL_SERVER_ERROR, e));
        }
    }

    private Uni<Rotation> invalid() {
        return Uni.createFrom().item(new Rotation.Invalid());
    }

    private Instant min(Instant first, Instant second) {
        return first.isBefore(second) ? first : second;
    }

    private byte[] generateTokenBytes() {
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        return bytes;
    }
}

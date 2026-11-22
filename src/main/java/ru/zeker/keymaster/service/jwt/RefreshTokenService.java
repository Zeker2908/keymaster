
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
        this.maxSessions = config.maxSessions();
        this.random = random;
        this.refreshTokens = refreshTokens;
        this.mapper = mapper;
    }

    public Uni<String> issue(UUID userId, Instant now) {
        log.info("Issuing refresh token for user id={}", userId);

        return Panache.withTransaction(() -> refreshTokens.lockPrincipal(userId)
                .chain(() -> refreshTokens.countLiveFamilies(userId, now)
                        .chain(count -> {
                            long revokeCount = count - maxSessions + 1;

                            if (revokeCount <= 0) {
                                return generate(now, userId);
                            }

                            return refreshTokens.findOldestLiveFamilyIds(
                                            userId, now, Math.toIntExact(revokeCount))
                                    .chain(familyIds -> refreshTokens.revokeFamilies(
                                                    userId, familyIds, now, RevokedReason.SESSION_LIMIT)
                                            .invoke(updated -> log.info(
                                                    "Revoked {} refresh tokens for session limit, userId={}",
                                                    updated, userId))
                                            .chain(() -> generate(now, userId)));
                        })
                ).invoke(() -> log.info("Refresh token issued for user id={}", userId)));
    }

    private Uni<String> generate(Instant now, UUID userId) {
        byte[] rawToken = generateTokenBytes();

        try {
            String token = Consts.BASE64_URL_ENCODER.encodeToString(rawToken);
            byte[] hashToken = Secrets.sha256(token.getBytes(StandardCharsets.UTF_8));

            Instant familyExpiresAt = now.plus(absoluteTtl);
            Instant expiresAt = min(now.plus(ttl), familyExpiresAt);

            RefreshTimeline timeline = new RefreshTimeline(
                    now,
                    expiresAt,
                    familyExpiresAt
            );

            RefreshToken entity = mapper.toEntity(hashToken, userId, timeline);

            return refreshTokens.persist(entity)
                    .replaceWith(token)
                    .eventually(() -> Secrets.wipe(rawToken));
        } catch (Exception e) {
            log.error("Failed to generate refresh token for userId={}", userId, e);
            Secrets.wipe(rawToken);
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INTERNAL_SERVER_ERROR, e));
        }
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

package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.entity.RefreshToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@ApplicationScoped
public class RefreshTokenRepository implements PanacheRepositoryBase<RefreshToken, UUID> {

    public Uni<RefreshToken> findByTokenHash(byte[] tokenHash) {
        return find("tokenHash = :hash", Map.of("hash", tokenHash)).firstResult();
    }

    public Uni<UUID> findPrincipalIdByActiveTokenHash(byte[] tokenHash, Instant now) {
        return getSession()
                .chain(session -> session.createQuery("""
                                select rt.principal.id
                                from RefreshToken rt
                                where rt.tokenHash = :hash
                                    and rt.usedAt is null
                                    and rt.revokedAt is null
                                    and rt.timeline.expiresAt > :now
                                """, UUID.class)
                        .setParameter("hash", tokenHash)
                        .setParameter("now", now)
                        .getSingleResultOrNull());
    }

    public Uni<List<UUID>> findOldestLiveSessionIds(UUID principalId, Instant now, int limit) {
        return getSession()
                .chain(session -> session.createQuery("""
                                select rt.sessionId
                                from RefreshToken rt
                                where rt.principal.id = :principalId
                                  and rt.usedAt is null
                                  and rt.revokedAt is null
                                  and rt.timeline.expiresAt > :now
                                group by rt.sessionId
                                order by min(rt.timeline.sessionExpiresAt)
                                """, UUID.class)
                        .setParameter("principalId", principalId)
                        .setParameter("now", now)
                        .setMaxResults(limit)
                        .getResultList());
    }

    public Uni<Long> countLiveSessions(UUID principalId, Instant now) {
        return getSession()
                .chain(session -> session.createQuery("""
                                select count(distinct rt.sessionId)
                                from RefreshToken rt
                                where rt.principal.id = :principalId
                                  and rt.usedAt is null
                                  and rt.revokedAt is null
                                  and rt.timeline.expiresAt > :now
                                """, Long.class)
                        .setParameter("principalId", principalId)
                        .setParameter("now", now)
                        .getSingleResult());
    }

    public Uni<RefreshToken> claimAndGet(byte[] hash, Instant now) {
        return getSession().flatMap(s -> s.createNativeQuery("""
                        update {h-schema}refresh_token
                           set used_at = :now
                         where token_hash = :hash
                           and used_at is null
                           and revoked_at is null
                           and expires_at > :now
                        returning *
                        """, RefreshToken.class)
                .setParameter("now", now)
                .setParameter("hash", hash)
                .getSingleResultOrNull());
    }

    public Uni<Integer> revoke(byte[] tokenHash, RevokedReason reason, Instant now) {
        return update("""
                revokedAt = ?1,
                revokedReason = ?2
                where tokenHash = ?3
                  and revokedAt is null
                """, now, reason, tokenHash);
    }

    public Uni<Integer> revokeAll(UUID principalId, RevokedReason reason, Instant now) {
        return update("""
                revokedAt = ?1, revokedReason = ?2
                where principal.id = ?3
                  and revokedAt is null
                """, now, reason, principalId);
    }

    public Uni<Integer> revokeSession(UUID sessionId, RevokedReason reason, Instant now) {
        return update("""
                revokedAt = ?1,
                revokedReason = ?2
                where sessionId = ?3
                  and revokedAt is null
                """, now, reason, sessionId);
    }

    public Uni<Integer> revokeSessions(UUID principalId, List<UUID> sessionIds, RevokedReason reason, Instant now) {
        return update("""
                revokedAt = ?1, revokedReason = ?2
                where principal.id = ?3
                  and sessionId in ?4
                  and revokedAt is null
                """, now, reason, principalId, sessionIds);
    }

    public Uni<Void> lockPrincipal(UUID principalId) {
        return getSession()
                .chain(session -> session.createNativeQuery("""
                                select id
                                from keymaster.principal
                                where id = :principalId
                                for update
                                """, UUID.class)
                        .setParameter("principalId", principalId)
                        .getSingleResultOrNull()
                        .replaceWithVoid());
    }
}

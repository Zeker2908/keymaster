package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.SigningKey;
import ru.zeker.keymaster.domain.key.KeyHeader;
import ru.zeker.keymaster.domain.key.SigningKeyInfo;
import ru.zeker.keymaster.domain.key.SigningKeyMetadata;

import java.time.Instant;
import java.util.List;

@ApplicationScoped
public class SigningKeyRepository implements PanacheRepositoryBase<SigningKey, String> {

        private static final long LIFECYCLE_LOCK_KEY = 0x4B45594D41535431L;

    public Uni<SigningKeyMetadata> findActiveKey(Instant now) {
        return getSession()
                .chain(session -> session.createQuery("""
                            SELECT new ru.zeker.keymaster.domain.key.SigningKeyMetadata(k.kid, k.alg)
                            FROM SigningKey k
                            WHERE k.timeline.activateAt <= :now
                              AND (k.timeline.retireAt IS NULL OR k.timeline.retireAt > :now)
                              AND (k.timeline.revokedAt IS NULL OR k.timeline.revokedAt > :now)
                            """, SigningKeyMetadata.class)
                        .setParameter("now", now)
                        .getSingleResultOrNull());
    }

    public Uni<List<KeyHeader>> listPublishedKeys(Instant now) {
        return getSession()
                .chain(session -> session.createQuery("""
                                SELECT new ru.zeker.keymaster.domain.key.KeyHeader(
                                    k.kid,
                                    k.alg,
                                    k.publicKey,
                                    k.timeline.publishAt,
                                    k.timeline.activateAt,
                                    k.timeline.retireAt,
                                    k.timeline.removeAt,
                                    k.timeline.revokedAt
                                )
                                FROM SigningKey k
                                WHERE k.timeline.publishAt <= :now
                                  AND (k.timeline.revokedAt IS NULL OR k.timeline.revokedAt > :now)
                                  AND (k.timeline.removeAt IS NULL OR k.timeline.removeAt > :now)
                                """, KeyHeader.class)
                        .setParameter("now", now)
                        .getResultList());
    }

    public Uni<List<SigningKeyInfo>> listInfos() {
        return getSession()
                .chain(session -> session.createQuery("""
                                SELECT new ru.zeker.keymaster.domain.key.SigningKeyInfo(
                                    k.kid,
                                    k.alg,
                                    k.timeline.publishAt,
                                    k.timeline.activateAt,
                                    k.timeline.retireAt,
                                    k.timeline.removeAt,
                                    k.timeline.revokedAt,
                                    k.createdAt
                                )
                                FROM SigningKey k
                                ORDER BY k.timeline.publishAt, k.kid
                                """, SigningKeyInfo.class)
                        .getResultList());
    }

    public Uni<SigningKey> findByKid(String kid) {
        return find("kid = ?1", kid)
                .firstResult();
    }

    public Uni<Boolean> existsAny() {
        return count().map(count -> count > 0);
    }

    public Uni<SigningKey> create(SigningKey key) {
        return PersistenceErrors.translate(persistAndFlush(key));
    }

    public Uni<Void> lockLifecycle() {
        return getSession()
                .chain(session -> session.createNativeQuery("""
                                SELECT 1
                                FROM (SELECT pg_advisory_xact_lock(:lockKey)) AS locked
                                """, Integer.class)
                        .setParameter("lockKey", LIFECYCLE_LOCK_KEY)
                        .getSingleResult()
                        .replaceWithVoid());
    }

    public Uni<Integer> updateSchedule(String kid, Instant retireAt, Instant removeAt) {
        return PersistenceErrors.translate(getSession()
                .chain(session -> session.createNativeQuery("""
                                UPDATE {h-schema}signing_key
                                SET retire_at = :retireAt,
                                    remove_at = :removeAt
                                WHERE kid = :kid
                                """)
                        .setParameter("retireAt", retireAt)
                        .setParameter("removeAt", removeAt)
                        .setParameter("kid", kid)
                        .executeUpdate()));
    }

    public Uni<Integer> resetSchedule(String kid) {
        return PersistenceErrors.translate(getSession()
                .chain(session -> session.createNativeQuery("""
                                UPDATE {h-schema}signing_key
                                SET retire_at = NULL,
                                    remove_at = NULL
                                WHERE kid = :kid
                                """)
                        .setParameter("kid", kid)
                        .executeUpdate()));
    }

    public Uni<Integer> updateActivation(String kid, Instant activateAt) {
        return PersistenceErrors.translate(getSession()
                .chain(session -> session.createNativeQuery("""
                                UPDATE {h-schema}signing_key
                                SET activate_at = :activateAt
                                WHERE kid = :kid
                                """)
                        .setParameter("activateAt", activateAt)
                        .setParameter("kid", kid)
                        .executeUpdate()));
    }

    public Uni<Integer> revokeActive(String kid, Instant now) {
        return PersistenceErrors.translate(getSession()
                .chain(session -> session.createNativeQuery("""
                                UPDATE {h-schema}signing_key
                                SET retire_at = :now,
                                    revoked_at = :now
                                WHERE kid = :kid
                                """)
                        .setParameter("now", now)
                        .setParameter("kid", kid)
                        .executeUpdate()));
    }

    public Uni<Integer> cancelPlanned(String kid, Instant now) {
        return PersistenceErrors.translate(getSession()
                .chain(session -> session.createNativeQuery("""
                                UPDATE {h-schema}signing_key
                                SET retire_at = activate_at,
                                    remove_at = NULL,
                                    revoked_at = :now
                                WHERE kid = :kid
                                """)
                        .setParameter("now", now)
                        .setParameter("kid", kid)
                        .executeUpdate()));
    }

    public Uni<Integer> revokeOnly(String kid, Instant now) {
        return PersistenceErrors.translate(getSession()
                .chain(session -> session.createNativeQuery("""
                                UPDATE {h-schema}signing_key
                                SET revoked_at = :now
                                WHERE kid = :kid
                                """)
                        .setParameter("now", now)
                        .setParameter("kid", kid)
                        .executeUpdate()));
    }

    public Uni<Integer> deleteTerminalBefore(Instant cutoff, int limit) {
        return PersistenceErrors.translate(getSession()
                .chain(session -> session.createNativeQuery("""
                                DELETE FROM {h-schema}signing_key
                                WHERE kid IN (
                                    SELECT kid
                                    FROM {h-schema}signing_key
                                    WHERE (revoked_at IS NOT NULL OR remove_at IS NOT NULL)
                                      AND COALESCE(revoked_at, remove_at) < :cutoff
                                    ORDER BY COALESCE(revoked_at, remove_at), kid
                                    LIMIT :limit
                                    FOR UPDATE SKIP LOCKED
                                )
                                """)
                        .setParameter("cutoff", cutoff)
                        .setParameter("limit", limit)
                        .executeUpdate()));
    }
}

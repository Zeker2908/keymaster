package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.LockModeType;
import ru.zeker.keymaster.domain.entity.AdminSessionEntity;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

@ApplicationScoped
public class AdminSessionRepository implements PanacheRepositoryBase<AdminSessionEntity, String> {

    private static final long REGISTRATION_LOCK_KEY = 0x4B4D414453455331L;

    public Uni<Void> lockRegistration() {
        return getSession()
                .chain(session -> session.createNativeQuery("""
                                SELECT 1
                                FROM (SELECT pg_advisory_xact_lock(:lockKey)) AS locked
                                """, Integer.class)
                        .setParameter("lockKey", REGISTRATION_LOCK_KEY)
                        .getSingleResult()
                        .replaceWithVoid());
    }

    public Uni<AdminSessionEntity> lockSession(String sessionIdHash) {
        return find("id = ?1", sessionIdHash)
                .withLock(LockModeType.PESSIMISTIC_WRITE)
                .firstResult();
    }

    public Uni<List<AdminSessionEntity>> lockExpired(Instant now, int limit) {
        return getSession()
                .chain(session -> session.createNativeQuery("""
                                SELECT *
                                FROM {h-schema}admin_session
                                WHERE expires_at <= :now
                                   OR refresh_expires_at <= :now
                                ORDER BY LEAST(expires_at, refresh_expires_at), session_id_hash
                                LIMIT :limit
                                FOR UPDATE SKIP LOCKED
                                """, AdminSessionEntity.class)
                        .setParameter("now", now)
                        .setParameter("limit", limit)
                        .getResultList());
    }

    public Uni<Long> countLive(Instant now) {
        return count("expiresAt > ?1 and refreshExpiresAt > ?1", now);
    }

    public Uni<List<AdminSessionEntity>> lockStaleMasterKeyBatch(
            int activeVersion,
            Set<Integer> availableVersions,
            Instant now,
            int limit
    ) {
        if (availableVersions.isEmpty()) {
            return Uni.createFrom().item(List.of());
        }

        List<Integer> versions = availableVersions.stream().sorted().toList();
        String placeholders = IntStream.range(0, versions.size())
                .mapToObj(index -> ":version" + index)
                .collect(Collectors.joining(", "));
        String sql = """
                SELECT *
                FROM {h-schema}admin_session
                WHERE master_key_version <> :activeVersion
                  AND master_key_version IN (%s)
                  AND expires_at > :now
                  AND refresh_expires_at > :now
                ORDER BY expires_at, session_id_hash
                LIMIT :limit
                FOR UPDATE SKIP LOCKED
                """.formatted(placeholders);

        return getSession().chain(session -> {
            var query = session.createNativeQuery(sql, AdminSessionEntity.class)
                    .setParameter("activeVersion", activeVersion)
                    .setParameter("now", now)
                    .setParameter("limit", limit);
            for (int i = 0; i < versions.size(); i++) {
                query.setParameter("version" + i, versions.get(i));
            }
            return query.getResultList();
        });
    }

    public Uni<Long> countStaleMasterKeyRows(int activeVersion, Instant now) {
        return count("masterKeyVersion <> ?1 and expiresAt > ?2 and refreshExpiresAt > ?2",
                activeVersion, now);
    }

    public Uni<Integer> touch(String sessionIdHash, Instant now) {
        return update("lastSeenAt = ?1 where id = ?2", now, sessionIdHash);
    }

    public Uni<Integer> setFlash(String sessionIdHash, String type, String message) {
        return update("flashType = ?1, flashMessage = ?2 where id = ?3",
                type, message, sessionIdHash);
    }
}

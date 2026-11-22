package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.entity.RefreshToken;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@ApplicationScoped
public class RefreshTokenRepository implements PanacheRepositoryBase<RefreshToken, UUID> {

    public Uni<Long> countLiveFamilies(UUID principalId, Instant now) {
        return getSession()
                .chain(session -> session.createQuery("""
                                select count(distinct rt.familyId)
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

    public Uni<List<UUID>> findOldestLiveFamilyIds(UUID principalId, Instant now, int limit) {
        return getSession()
                .chain(session -> session.createQuery("""
                                select rt.familyId
                                from RefreshToken rt
                                where rt.principal.id = :principalId
                                  and rt.usedAt is null
                                  and rt.revokedAt is null
                                  and rt.timeline.expiresAt > :now
                                group by rt.familyId
                                order by min(rt.timeline.familyExpiresAt)
                                """, UUID.class)
                        .setParameter("principalId", principalId)
                        .setParameter("now", now)
                        .setMaxResults(limit)
                        .getResultList());
    }

    public Uni<Integer> revokeFamilies(UUID principalId, List<UUID> familyIds, Instant now, RevokedReason reason) {
        return update("""
                revokedAt = ?1, revokedReason = ?2
                where principal.id = ?3
                  and familyId in ?4
                  and revokedAt is null
                """, now, reason, principalId, familyIds);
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

package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.TotpCredential;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

@ApplicationScoped
public class TotpCredentialRepository implements PanacheRepositoryBase<TotpCredential, UUID> {

    public Uni<TotpCredential> findByPrincipalId(UUID principalId) {
        return findById(principalId);
    }

    public Uni<TotpCredential> findConfirmedByPrincipalId(UUID principalId) {
        return find("principalId = ?1 and confirmedAt is not null", principalId).firstResult();
    }

    public Uni<Integer> claimStep(UUID principalId, long step, Instant now) {
        return getSession().chain(session -> session.createNativeQuery("""
                        UPDATE {h-schema}totp_credential
                        SET last_used_step = :step,
                            updated_at = :now
                        WHERE principal_id = :principalId
                          AND confirmed_at IS NOT NULL
                          AND (last_used_step IS NULL OR last_used_step < :step)
                        """)
                .setParameter("step", step)
                .setParameter("now", now)
                .setParameter("principalId", principalId)
                .executeUpdate());
    }

    public Uni<List<TotpCredential>> lockStaleMasterKeyBatch(
            int activeVersion,
            Set<Integer> availableVersions,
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
                FROM {h-schema}totp_credential
                WHERE master_key_version <> :activeVersion
                  AND master_key_version IN (%s)
                ORDER BY master_key_version, principal_id
                LIMIT :limit
                FOR UPDATE SKIP LOCKED
                """.formatted(placeholders);

        return getSession().chain(session -> {
            var query = session.createNativeQuery(sql, TotpCredential.class)
                    .setParameter("activeVersion", activeVersion)
                    .setParameter("limit", limit);
            for (int i = 0; i < versions.size(); i++) {
                query.setParameter("version" + i, versions.get(i));
            }
            return query.getResultList();
        });
    }

    public Uni<Long> countStaleMasterKeyRows(int activeVersion) {
        return count("masterKeyVersion <> ?1", activeVersion);
    }
}

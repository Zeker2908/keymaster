package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.TotpRecoveryCode;

import java.time.Instant;
import java.util.UUID;

@ApplicationScoped
public class TotpRecoveryCodeRepository implements PanacheRepositoryBase<TotpRecoveryCode, UUID> {

    public Uni<Integer> consume(UUID principalId, byte[] codeHash, Instant now) {
        return update("""
                usedAt = ?1
                where principalId = ?2
                  and codeHash = ?3
                  and usedAt is null
                """, now, principalId, codeHash);
    }

    public Uni<Long> deleteByPrincipalId(UUID principalId) {
        return delete("principalId = ?1", principalId);
    }
}

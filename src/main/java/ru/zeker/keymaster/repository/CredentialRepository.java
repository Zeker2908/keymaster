package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.Credential;

import java.util.UUID;

@ApplicationScoped
public class CredentialRepository implements PanacheRepositoryBase<Credential, UUID> {

    public Uni<Integer> changeSecretHash(UUID principalId, String newSecretHash) {
        return update("""
                secretHash = ?1
                where principalId = ?2
                """, newSecretHash, principalId);
    }
}

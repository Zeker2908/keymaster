package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.LoginChallenge;

import java.time.Instant;
import java.util.UUID;

@ApplicationScoped
public class LoginChallengeRepository implements PanacheRepositoryBase<LoginChallenge, String> {

    public Uni<Integer> consume(String tokenHash, Instant now, int maxAttempts) {
        return getSession().chain(session -> session.createNativeQuery("""
                        UPDATE {h-schema}login_challenge
                        SET consumed_at = :now
                        WHERE token_hash = :hash
                          AND consumed_at IS NULL
                          AND expires_at > :now
                          AND failed_attempts < :maxAttempts
                        """)
                .setParameter("now", now)
                .setParameter("hash", tokenHash)
                .setParameter("maxAttempts", maxAttempts)
                .executeUpdate());
    }

    public Uni<Integer> recordFailure(String tokenHash, Instant now, int maxAttempts) {
        return getSession().chain(session -> session.createNativeQuery("""
                        UPDATE {h-schema}login_challenge
                        SET failed_attempts = failed_attempts + 1,
                            consumed_at = CASE
                                WHEN failed_attempts + 1 >= :maxAttempts THEN :now
                                ELSE consumed_at
                            END
                        WHERE token_hash = :hash
                          AND consumed_at IS NULL
                          AND expires_at > :now
                        """)
                .setParameter("now", now)
                .setParameter("hash", tokenHash)
                .setParameter("maxAttempts", maxAttempts)
                .executeUpdate());
    }

    public Uni<Long> deleteFinished(Instant now) {
        return delete("expiresAt <= ?1 or consumedAt is not null", now);
    }

    public Uni<Long> deleteByPrincipalId(UUID principalId) {
        return delete("principalId = ?1", principalId);
    }
}

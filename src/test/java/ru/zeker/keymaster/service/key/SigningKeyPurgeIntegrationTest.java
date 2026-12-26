package ru.zeker.keymaster.service.key;

import io.quarkus.test.junit.QuarkusTest;
import io.vertx.mutiny.sqlclient.Tuple;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.key.KeyTimeline;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
class SigningKeyPurgeIntegrationTest extends SigningKeyIntegrationTestBase {

    @Test
    void purgesOnlyTerminalKeysOlderThanRetention() throws Throwable {
        Instant now = Instant.now();
        String activeKid = createActiveKey(now.minus(Duration.ofDays(2)));

        Instant oldStart = now.minus(Duration.ofDays(100));
        String oldRemovedKid = createKey(
                oldStart,
                oldStart.plus(Duration.ofHours(1)),
                oldStart.plus(Duration.ofHours(2)),
                oldStart.plus(Duration.ofHours(4)),
                null);

        Instant revokedStart = now.minus(Duration.ofDays(80));
        Instant revokedActivate = now.plus(Duration.ofDays(10));
        String oldRevokedKid = createKey(
                revokedStart,
                revokedActivate,
                revokedActivate,
                null,
                now.minus(Duration.ofDays(70)));

        Instant recentStart = now.minus(Duration.ofDays(20));
        String recentRemovedKid = createKey(
                recentStart,
                recentStart.plus(Duration.ofHours(1)),
                recentStart.plus(Duration.ofHours(2)),
                recentStart.plus(Duration.ofHours(4)),
                null);

        Instant recentRevokedActivate = now.plus(Duration.ofDays(20));
        String recentRevokedKid = createKey(
                now.minus(Duration.ofDays(10)),
                recentRevokedActivate,
                recentRevokedActivate,
                null,
                now.minus(Duration.ofDays(5)));

        Instant retiredStart = now.minus(Duration.ofDays(50));
        String oldRetiredKid = createKey(
                retiredStart,
                retiredStart.plus(Duration.ofHours(1)),
                retiredStart.plus(Duration.ofHours(2)),
                null,
                null);

        long purged = run(() -> keys.purgeExpired());

        assertEquals(2L, purged);
        Set<String> remaining = SigningKeyTestStore.loadAll(pool).stream()
                .map(StoredKey::kid)
                .collect(Collectors.toSet());
        assertEquals(Set.of(activeKid, recentRemovedKid, recentRevokedKid, oldRetiredKid), remaining);
        assertEquals(0L, run(() -> keys.purgeExpired()), "second purge must be a no-op");
        assertEquals(remaining, SigningKeyTestStore.loadAll(pool).stream()
                .map(StoredKey::kid)
                .collect(Collectors.toSet()));
    }

    @Test
    void purgesMoreThanOneBatchInASingleRun() throws Throwable {
        Instant now = Instant.now();
        String activeKid = createActiveKey(now.minus(Duration.ofDays(2)));
        int expiredCount = 205;

        pool.preparedQuery("""
                        WITH base AS (
                            SELECT alg, public_key, private_key_enc, nonce, master_key_version, created_at
                            FROM keymaster.signing_key
                            WHERE kid = $1
                        )
                        INSERT INTO keymaster.signing_key (
                            kid, alg, public_key, private_key_enc, nonce, master_key_version,
                            created_at, publish_at, activate_at, retire_at, remove_at, revoked_at
                        )
                        SELECT
                            'purge' || lpad(gs::text, 38, '0'),
                            b.alg, b.public_key, b.private_key_enc, b.nonce, b.master_key_version, b.created_at,
                            (now() - interval '100 days') + (gs * interval '2 hours'),
                            (now() - interval '100 days') + (gs * interval '2 hours'),
                            (now() - interval '100 days') + (gs * interval '2 hours') + interval '1 hour',
                            (now() - interval '100 days') + (gs * interval '2 hours') + interval '2 hours',
                            NULL
                        FROM base b
                        CROSS JOIN generate_series(1, $2) AS gs
                        """)
                .execute(Tuple.of(activeKid, expiredCount))
                .await().atMost(TIMEOUT);

        long purged = run(() -> keys.purgeExpired());

        assertEquals((long) expiredCount, purged);
        Set<String> remaining = SigningKeyTestStore.loadAll(pool).stream()
                .map(StoredKey::kid)
                .collect(Collectors.toSet());
        assertEquals(Set.of(activeKid), remaining);
    }

    private String createKey(
            Instant publishAt,
            Instant activateAt,
            Instant retireAt,
            Instant removeAt,
            Instant revokedAt
    ) {
        KeyTimeline timeline = new KeyTimeline(publishAt, activateAt, retireAt, removeAt, null);
        runVoid(() -> keys.createKey(Actor.SYSTEM, timeline, Algorithm.RS256));
        if (revokedAt != null) {
            pool.preparedQuery("""
                            UPDATE keymaster.signing_key
                            SET revoked_at = $3
                            WHERE publish_at = $1
                              AND activate_at = $2
                            """)
                    .execute(Tuple.of(
                            offset(publishAt),
                            offset(activateAt),
                            offset(revokedAt)))
                    .await().atMost(TIMEOUT);
        }
        return pool.preparedQuery("""
                        SELECT kid
                        FROM keymaster.signing_key
                        WHERE publish_at = $1
                          AND activate_at = $2
                        """)
                .execute(Tuple.of(offset(publishAt), offset(activateAt)))
                .map(rows -> rows.iterator().next().getString("kid"))
                .await().atMost(TIMEOUT);
    }
}

package ru.zeker.keymaster;

import io.quarkus.vertx.VertxContextSupport;
import io.smallrye.mutiny.Uni;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.key.KeyLifecycle;
import ru.zeker.keymaster.domain.key.KeyTimeline;
import ru.zeker.keymaster.service.key.SigningKeyCache;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.function.Supplier;

public abstract class SigningKeyIntegrationTestBase extends IntegrationTestBase {

    protected static final Duration OP_TIMEOUT = Duration.ofSeconds(90);

    @Inject
    protected SigningKeyService keys;

    @Inject
    protected KeyLifecycle lifecycle;

    @Inject
    protected SigningKeyCache cache;

    private List<StoredKey> keysBeforeTest;

    @BeforeEach
    void isolateSigningKeys() {
        keysBeforeTest = SigningKeyTestStore.loadAll(pool);
        SigningKeyTestStore.deleteAll(pool);
        run(() -> cache.invalidateAll());
    }

    @AfterEach
    void restoreSigningKeys() {
        try {
            SigningKeyTestStore.deleteAll(pool);
            if (keysBeforeTest != null) {
                for (StoredKey key : keysBeforeTest) {
                    SigningKeyTestStore.insert(pool, key);
                }
                keysBeforeTest.clear();
            }
        } finally {
            run(() -> cache.invalidateAll());
        }
    }

    protected String createActiveKey(Instant activateAt) throws Throwable {
        return createActiveKey(activateAt, Algorithm.RS256);
    }

    protected String createActiveKey(Instant activateAt, Algorithm algorithm) throws Throwable {
        KeyTimeline timeline = new KeyTimeline(
                activateAt.minus(lifecycle.publishLead()),
                activateAt,
                null,
                null,
                null
        );
        run(() -> keys.createKey(Actor.SYSTEM, timeline, algorithm));
        return onlyKeyKid();
    }

    protected String onlyKeyKid() {
        return pool.query("SELECT kid FROM keymaster.signing_key")
                .execute()
                .map(rows -> rows.iterator().next().getString("kid"))
                .await().atMost(TIMEOUT);
    }

    protected void updateTimestamps(String kid, Instant publishAt, Instant activateAt,
                                    Instant retireAt, Instant removeAt, Instant revokedAt) {
        pool.preparedQuery("""
                        UPDATE keymaster.signing_key
                        SET publish_at = $2,
                            activate_at = $3,
                            retire_at = $4,
                            remove_at = $5,
                            revoked_at = $6
                        WHERE kid = $1
                        """)
                .execute(Tuple.from(new Object[]{
                        kid,
                        offset(publishAt),
                        offset(activateAt),
                        offset(retireAt),
                        offset(removeAt),
                        offset(revokedAt)
                }))
                .await().atMost(TIMEOUT);
    }

    protected void backdatePublish(String kid, Instant publishAt) {
        pool.preparedQuery("UPDATE keymaster.signing_key SET publish_at = $2 WHERE kid = $1")
                .execute(Tuple.of(kid, offset(publishAt)))
                .await().atMost(TIMEOUT);
    }

    protected StoredKey loadStoredKey(String kid) {
        return SigningKeyTestStore.load(pool, kid);
    }

    protected String onlyActiveKid() {
        return pool.query("""
                        SELECT kid
                        FROM keymaster.signing_key
                        WHERE revoked_at IS NULL AND (retire_at IS NULL OR retire_at > now())
                        """)
                .execute()
                .map(rows -> rows.iterator().next().getString("kid"))
                .await().atMost(TIMEOUT);
    }

    protected long auditCount(String action, String kid) {
        return count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE target_type = 'signing_key'
                  AND action = $1
                  AND target_id = $2
                """, action, kid);
    }

    protected String auditDetails(String action, String kid) {
        return pool.preparedQuery("""
                        SELECT details::text AS details
                        FROM keymaster.audit_log
                        WHERE target_type = 'signing_key'
                          AND action = $1
                          AND target_id = $2
                        ORDER BY id DESC
                        LIMIT 1
                        """)
                .execute(Tuple.of(action, kid))
                .map(rows -> {
                    for (var row : rows) {
                        return row.getString("details");
                    }
                    return null;
                })
                .await().atMost(TIMEOUT);
    }

    protected static OffsetDateTime offset(Instant instant) {
        return instant == null ? null : OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }

    protected static <T> T run(Supplier<Uni<T>> supplier) {
        try {
            return VertxContextSupport.subscribeAndAwait(() -> supplier.get()
                    .ifNoItem()
                    .after(OP_TIMEOUT)
                    .fail());
        } catch (Throwable failure) {
            throw propagate(failure);
        }
    }

    protected static void runVoid(Supplier<Uni<Void>> supplier) {
        run(supplier);
    }

    protected static Throwable runFailure(Supplier<Uni<?>> supplier) {
        try {
            VertxContextSupport.subscribeAndAwait(() -> supplier.get()
                    .ifNoItem()
                    .after(OP_TIMEOUT)
                    .fail());
        } catch (Throwable failure) {
            return failure;
        }
        throw new AssertionError("Expected failure but operation succeeded");
    }

    protected static <T extends Throwable> T findCause(Throwable failure, Class<T> type) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (type.isInstance(cause)) {
                return type.cast(cause);
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static <E extends Throwable> RuntimeException propagate(Throwable failure) throws E {
        throw (E) failure;
    }
}

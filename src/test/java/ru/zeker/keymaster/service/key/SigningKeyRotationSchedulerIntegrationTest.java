package ru.zeker.keymaster.service.key;

import com.nimbusds.jwt.SignedJWT;
import io.micrometer.core.instrument.MeterRegistry;
import io.quarkus.test.junit.QuarkusMock;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.domain.key.KeyState;
import ru.zeker.keymaster.domain.key.SigningKeyView;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.jwt.AccessTokenFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class SigningKeyRotationSchedulerIntegrationTest extends SigningKeyIntegrationTestBase {

    @Inject
    SigningKeyRotationScheduler scheduler;

    @Inject
    ActiveKeyResolver activeKeyResolver;

    @Inject
    AccessTokenFactory tokenFactory;

    @Inject
    MeterRegistry meterRegistry;

    @Inject
    KeysConfig keysConfig;

    @Test
    void noActiveKeyPromotesPublishedPlannedKeyAndSigningWorksImmediately() throws Throwable {
        Instant now = Instant.now();
        String plannedKid = createActiveKey(now.plus(Duration.ofMinutes(5)));
        assertEquals("PLANNED", stateAt(plannedKid).name());
        long createdBefore = auditCount("key.created", plannedKid);

        runVoid(() -> scheduler.tick());

        assertEquals(1, loadAll().size(), "promotion must not create a new key");
        StoredKey promoted = loadStoredKey(plannedKid);
        assertNull(promoted.revokedAt());
        assertFalse(promoted.activateAt().toInstant().isAfter(Instant.now()));
        assertEquals(KeyState.ACTIVE, stateAt(plannedKid));
        assertEquals(plannedKid, run(() -> keys.findActive(Instant.now())).kid(),
                "promoted key must be used for signing immediately");
        var activeData = run(() -> activeKeyResolver.activeKey(Instant.now()));
        SignedJWT token = (SignedJWT) tokenFactory.issue(
                activeData,
                new Subject(UUID.randomUUID(), null, List.of("account")),
                Instant.now());
        assertEquals(plannedKid, token.getHeader().getKeyID(),
                "promoted key must sign tokens immediately after the tick");
        assertEquals(createdBefore, auditCount("key.created", plannedKid));
        assertEquals(1L, auditCount("key.promoted", plannedKid));
        assertEquals(0L, auditCount("key.revoked", plannedKid));
    }

    @Test
    void noActiveOrPlannedKeyCreatesEmergencyAndCancelsPending() throws Throwable {
        Instant now = Instant.now();
        String pendingKid = createActiveKey(now.plus(Duration.ofHours(1)));
        assertEquals("PENDING", stateAt(pendingKid).name());

        runVoid(() -> scheduler.tick());

        assertEquals(2, loadAll().size(), "emergency rotation must create exactly one key");
        StoredKey pending = loadStoredKey(pendingKid);
        assertNotNull(pending.revokedAt(), "pending key must be cancelled");
        StoredKey emergency = loadAll().stream()
                .filter(key -> !key.kid().equals(pendingKid))
                .findFirst()
                .orElseThrow(() -> new AssertionError("expected emergency key"));
        assertNull(emergency.revokedAt());
        assertFalse(emergency.activateAt().toInstant().isAfter(Instant.now()));
        assertEquals(emergency.kid(), run(() -> keys.findActive(Instant.now())).kid());
        assertEquals(1L, auditCount("key.revoked", pendingKid));
        assertEquals(1L, auditCount("key.created", emergency.kid()));
    }

    @Test
    void afterKeySwitchNextTickSchedulesSuccessorForNewActivePeriod() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));
        backdatePublish(planned.kid(), now.minus(Duration.ofHours(1)));

        runVoid(() -> keys.revoke(Actor.SYSTEM, oldKid, false));
        StoredKey active = loadStoredKey(planned.kid());
        assertNull(active.revokedAt());
        Instant activeAt = active.activateAt().toInstant();

        runVoid(() -> scheduler.tick());

        SigningKeyView next = run(() -> keys.list()).stream()
                .filter(view -> !view.kid().equals(oldKid))
                .filter(view -> !view.kid().equals(planned.kid()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("expected next planned successor"));
        assertEquals(KeyState.PLANNED, next.state());
        StoredKey nextStored = loadStoredKey(next.kid());
        assertEquals(activeAt.plus(keysConfig.rotationPeriod()), nextStored.activateAt().toInstant());
        assertEquals(nextStored.activateAt().toInstant(),
                loadStoredKey(planned.kid()).retireAt().toInstant());
    }

    @Test
    void emptyDatabaseTickIsNoOpAndOnceActiveExistsTickSchedulesSuccessor() throws Throwable {
        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.signing_key"));
        long auditsBefore = count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE target_type = 'signing_key'
                """);

        runVoid(() -> scheduler.tick());
        runVoid(() -> scheduler.tick());

        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.signing_key"),
                "tick on empty DB must not create emergency key");
        assertEquals(auditsBefore, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE target_type = 'signing_key'
                """),
                "ticks on empty DB must not write signing key audit entries");

        String initialKid = createActiveKey(Instant.now().minus(Duration.ofDays(2)));
        runVoid(() -> scheduler.tick());

        List<StoredKey> afterSecond = loadAll();
        assertEquals(2, afterSecond.size(), "tick with active key must create exactly one planned successor");
        SigningKeyView successor = run(() -> keys.list()).stream()
                .filter(view -> !view.kid().equals(initialKid))
                .findFirst()
                .orElseThrow();
        assertEquals(KeyState.PLANNED, successor.state());
        assertEquals(Algorithm.RS256, successor.algorithm());

        StoredKey current = loadStoredKey(initialKid);
        StoredKey planned = loadStoredKey(successor.kid());
        assertEquals(planned.activateAt().toInstant(), current.retireAt().toInstant());
        assertEquals(planned.activateAt().toInstant().plus(lifecycle.removeDelay()),
                current.removeAt().toInstant());

        long auditBeforeNoop = count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE target_type = 'signing_key'
                  AND target_id IN ($1, $2)
                """, initialKid, successor.kid());

        runVoid(() -> scheduler.tick());
        runVoid(() -> scheduler.tick());

        assertEquals(2, loadAll().size(), "repeated ticks must not add keys");
        assertEquals(auditBeforeNoop, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE target_type = 'signing_key'
                  AND target_id IN ($1, $2)
                """, initialKid, successor.kid()));
    }

    @Test
    void tickReportsMetricsOnlyWhenActingAndAgingKey() throws Throwable {
        Instant activateAt = Instant.now().minus(Duration.ofDays(32));
        createActiveKey(activateAt);

        double tooOldBefore = counter("keymaster.signing.key.too_old", null);
        double createBefore = counter("keymaster.signing.rotation.actions", "CreateSuccessor");

        runVoid(() -> scheduler.tick());

        assertEquals(tooOldBefore + 1, counter("keymaster.signing.key.too_old", null));
        assertEquals(createBefore + 1,
                counter("keymaster.signing.rotation.actions", "CreateSuccessor"));

        double afterAction = counter("keymaster.signing.rotation.actions", "CreateSuccessor");
        double noopBefore = counter("keymaster.signing.rotation.actions", "NoAction");

        runVoid(() -> scheduler.tick());

        assertEquals(afterAction, counter("keymaster.signing.rotation.actions", "CreateSuccessor"),
                "no-op tick must not increment action metrics");
        assertEquals(noopBefore, counter("keymaster.signing.rotation.actions", "NoAction"),
                "no-op tick must not increment action metrics");
    }

    @Test
    void tickLogsInfoOnlyWhenActing() throws Throwable {
        createActiveKey(Instant.now().minus(Duration.ofDays(2)));

        CapturingHandler logs = new CapturingHandler();
        org.jboss.logmanager.Logger logger =
                org.jboss.logmanager.LogContext.getLogContext().getLogger("");
        logger.addHandler(logs);
        try {
            runVoid(() -> scheduler.tick());

            String actingLogs = logs.text();
            assertTrue(actingLogs.contains("INFO"), () -> "expected INFO log, got: " + actingLogs);
            assertTrue(actingLogs.contains("rotation action CreateSuccessor"),
                    () -> "expected action INFO log, got: " + actingLogs);
            assertFalse(actingLogs.contains("ERROR"), () -> "unexpected ERROR log: " + actingLogs);

            logs.reset();
            runVoid(() -> scheduler.tick());

            String noopLogs = logs.text();
            assertFalse(noopLogs.contains("rotation action"),
                    () -> "no-op tick must not log action INFO, got: " + noopLogs);
            assertFalse(noopLogs.contains("too old"),
                    () -> "young key must not log aging ERROR, got: " + noopLogs);
        } finally {
            logger.removeHandler(logs);
        }
    }

    @Test
    void tickLogsErrorWhenActiveKeyIsTooOld() throws Throwable {
        createActiveKey(Instant.now().minus(Duration.ofDays(32)));

        CapturingHandler logs = new CapturingHandler();
        org.jboss.logmanager.Logger logger =
                org.jboss.logmanager.LogContext.getLogContext().getLogger("");
        logger.addHandler(logs);
        try {
            runVoid(() -> scheduler.tick());

            String text = logs.text();
            assertTrue(text.contains("ERROR"), () -> "expected ERROR log, got: " + text);
            assertTrue(text.contains("too old"), () -> "expected too old message, got: " + text);

            double age = gauge("keymaster.signing.key.age_seconds");
            assertTrue(age > Duration.ofDays(31).toSeconds(),
                    () -> "expected active key age gauge > 31 days, got: " + age);

            logs.reset();
            runVoid(() -> scheduler.tick());

            String repeated = logs.text();
            assertFalse(repeated.contains("too old"),
                    () -> "too-old error must be throttled for the same key, got: " + repeated);
        } finally {
            logger.removeHandler(logs);
        }
    }

    private double gauge(String name) {
        var gauge = meterRegistry.find(name).gauge();
        assertNotNull(gauge, () -> "gauge not registered: " + name);
        return gauge.value();
    }

    private static final class CapturingHandler extends java.util.logging.Handler {

        private final StringBuilder messages = new StringBuilder();

        private CapturingHandler() {
            setLevel(java.util.logging.Level.ALL);
        }

        @Override
        public void publish(java.util.logging.LogRecord record) {
            messages.append(record.getLevel())
                    .append(' ')
                    .append(record.getLoggerName())
                    .append(' ')
                    .append(record.getMessage())
                    .append('\n');
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }

        private String text() {
            return messages.toString();
        }

        private void reset() {
            messages.setLength(0);
        }
    }

    private double counter(String name, String action) {
        var search = meterRegistry.find(name);
        if (action != null) {
            search = search.tag("action", action);
        }
        var counter = search.counter();
        return counter == null ? 0.0 : counter.count();
    }

    @Test
    void tenParallelTicksCreateExactlyOneSuccessorWithoutErrors() throws Throwable {
        Instant fixedNow = Instant.now();
        QuarkusMock.installMockForType(Clock.fixed(fixedNow, ZoneOffset.UTC), Clock.class);
        createActiveKey(fixedNow.minus(Duration.ofDays(2)));
        String activeKid = onlyActiveKid();

        int parallelism = 10;
        CountDownLatch start = new CountDownLatch(1);
        List<CompletableFuture<Throwable>> futures = new ArrayList<>();

        for (int i = 0; i < parallelism; i++) {
            futures.add(CompletableFuture.supplyAsync(() -> {
                try {
                    start.await(30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return e;
                }
                try {
                    runVoid(() -> scheduler.tick());
                    return null;
                } catch (Throwable failure) {
                    return failure;
                }
            }));
        }

        start.countDown();

        List<Throwable> failures = new ArrayList<>();
        for (CompletableFuture<Throwable> future : futures) {
            Throwable failure = future.get(120, TimeUnit.SECONDS);
            if (failure != null) {
                failures.add(failure);
            }
        }
        assertTrue(failures.isEmpty(), () -> "parallel ticks failed: " + failures);

        assertEquals(2L, count("SELECT count(*) AS c FROM keymaster.signing_key"),
                "parallel ticks must create exactly one successor");
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.signing_key
                WHERE kid <> $1
                  AND revoked_at IS NULL
                """, activeKid));
        String successorKid = loadAll().stream()
                .map(StoredKey::kid)
                .filter(kid -> !kid.equals(activeKid))
                .findFirst()
                .orElseThrow();
        assertEquals(1L, auditCount("key.created", successorKid));
        assertEquals(activeKid, run(() -> keys.list()).stream()
                .filter(view -> view.state() == KeyState.ACTIVE)
                .findFirst()
                .orElseThrow()
                .kid());
    }

    @Test
    void parallelAdminSchedulingAndSchedulerTickCreateExactlyOneSuccessor() throws Throwable {
        createActiveKey(Instant.now().minus(Duration.ofDays(2)));

        CountDownLatch start = new CountDownLatch(1);
        CompletableFuture<Throwable> admin = CompletableFuture.supplyAsync(() -> {
            try {
                start.await(30, TimeUnit.SECONDS);
                run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));
                return null;
            } catch (Throwable failure) {
                return failure;
            }
        });
        CompletableFuture<Throwable> tick = CompletableFuture.supplyAsync(() -> {
            try {
                start.await(30, TimeUnit.SECONDS);
                runVoid(() -> scheduler.tick());
                return null;
            } catch (Throwable failure) {
                return failure;
            }
        });

        start.countDown();

        Throwable adminFailure = admin.get(120, TimeUnit.SECONDS);
        Throwable tickFailure = tick.get(120, TimeUnit.SECONDS);
        if (adminFailure != null) {
            KeyMasterException conflict = findCause(adminFailure, KeyMasterException.class);
            assertNotNull(conflict, () -> "unexpected admin failure: " + adminFailure);
            assertEquals(ErrorCode.KEY_SUCCESSOR_EXISTS, conflict.getCode());
        }
        if (tickFailure != null) {
            KeyMasterException conflict = findCause(tickFailure, KeyMasterException.class);
            assertNotNull(conflict, () -> "unexpected tick failure: " + tickFailure);
            assertEquals(ErrorCode.KEY_SCHEDULE_CONFLICT, conflict.getCode());
        }

        assertEquals(2L, count("SELECT count(*) AS c FROM keymaster.signing_key"),
                "admin POST and tick together must yield exactly one successor");
        long planned = count("""
                SELECT count(*) AS c
                FROM keymaster.signing_key
                WHERE revoked_at IS NULL
                """);
        assertEquals(2L, planned);
    }

    private List<StoredKey> loadAll() {
        return ru.zeker.keymaster.SigningKeyTestStore.loadAll(pool);
    }

    private KeyState stateAt(String kid) {
        return run(() -> keys.list()).stream()
                .filter(view -> view.kid().equals(kid))
                .findFirst()
                .orElseThrow()
                .state();
    }

}

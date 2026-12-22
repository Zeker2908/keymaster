package ru.zeker.keymaster.service.key;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.smallrye.mutiny.Uni;
import io.vertx.core.Vertx;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.key.KeyLifecycle;
import ru.zeker.keymaster.domain.key.RotationPlanner;
import ru.zeker.keymaster.service.metrics.SigningKeyMetrics;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SigningKeyRotationSchedulerTest {

    private static final Instant NOW = Instant.parse("2026-03-01T00:00:00Z");
    private static final Duration ROTATION_PERIOD = Duration.ofDays(30);
    private static final Duration ROTATION_TOLERANCE = Duration.ofDays(1);

    private final MutableClock clock = new MutableClock(NOW);
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final SigningKeyMetrics metrics = new SigningKeyMetrics(registry);
    private final SigningKeyService keys = mock(SigningKeyService.class);
    private final KeysConfig config = mock(KeysConfig.class);
    private final Vertx vertx = Vertx.vertx();

    SigningKeyRotationSchedulerTest() {
        when(config.rotationSchedulerEnabled()).thenReturn(true);
        when(config.rotationPeriod()).thenReturn(ROTATION_PERIOD);
        when(config.rotationTolerance()).thenReturn(ROTATION_TOLERANCE);
        when(config.jwksPollInterval()).thenReturn(Duration.ofSeconds(30));
        when(config.leeway()).thenReturn(Duration.ofSeconds(10));
        when(config.maxAccessTtl()).thenReturn(Duration.ofMinutes(10));
    }

    @AfterEach
    void closeVertx() {
        vertx.close();
    }

    @Test
    void scheduledTickRecoversFromFailureAndCountsFailedTickOnce() {
        when(keys.applyRotation(any(Actor.class), any(RotationPlanner.class)))
                .thenReturn(Uni.createFrom().failure(new IllegalStateException("database unavailable")));

        CapturingHandler logs = attachLogs();
        try {
            assertNull(scheduler().scheduledTick().await().indefinitely(),
                    "scheduled tick failure must be swallowed");
            String text = logs.text();
            assertTrue(text.contains("Scheduled signing key rotation tick failed"),
                    () -> "expected error log, got: " + text);
            assertEquals(1, occurrences(text, "Scheduled signing key rotation tick failed"),
                    () -> "failed tick must be logged once, got: " + text);
        } finally {
            detachLogs(logs);
        }

        assertEquals(1.0, registry.get("keymaster.signing.rotation.failures").counter().count());
    }

    @Test
    void disabledSchedulerDoesNotTick() {
        when(config.rotationSchedulerEnabled()).thenReturn(false);
        SigningKeyRotationScheduler scheduler = scheduler();

        assertNull(scheduler.scheduledTick().await().indefinitely());

        verify(keys, never()).applyRotation(any(Actor.class), any(RotationPlanner.class));
    }

    @Test
    void reportsActiveAndNextKeyTimestampsAndCountdown() {
        Instant activatedAt = NOW.minus(Duration.ofDays(5));
        Instant retiresAt = NOW.plus(Duration.ofDays(25));
        RotationPlanner.Plan plan = new RotationPlanner.Plan(
                new RotationPlanner.NoAction(), false, "kid-1", activatedAt, retiresAt, retiresAt);
        when(keys.applyRotation(any(Actor.class), any(RotationPlanner.class)))
                .thenReturn(Uni.createFrom().item(plan));

        scheduler().tick().await().indefinitely();

        assertEquals(activatedAt.toEpochMilli() / 1000.0,
                registry.get("keymaster.signing.key.activated_at_seconds").gauge().value(), 0.01);
        assertEquals(retiresAt.toEpochMilli() / 1000.0,
                registry.get("keymaster.signing.key.retires_at_seconds").gauge().value(), 0.01);
        assertEquals(retiresAt.toEpochMilli() / 1000.0,
                registry.get("keymaster.signing.key.next_activate_at_seconds").gauge().value(), 0.01);
        assertEquals(Duration.ofDays(25).toSeconds(),
                registry.get("keymaster.signing.key.seconds_to_next_rotation").gauge().value(), 0.01);
    }

    @Test
    void clearsScheduleTimestampsWhenThereIsNoActiveKey() {
        RotationPlanner.Plan plan = new RotationPlanner.Plan(
                new RotationPlanner.EmergencyKey(clock.instant(), clock.instant()),
                false, null, null, null, clock.instant());
        when(keys.applyRotation(any(Actor.class), any(RotationPlanner.class)))
                .thenReturn(Uni.createFrom().item(plan));

        scheduler().tick().await().indefinitely();

        assertEquals(Double.NaN,
                registry.get("keymaster.signing.key.activated_at_seconds").gauge().value());
        assertEquals(Double.NaN,
                registry.get("keymaster.signing.key.retires_at_seconds").gauge().value());
        assertEquals(clock.instant().toEpochMilli() / 1000.0,
                registry.get("keymaster.signing.key.next_activate_at_seconds").gauge().value(), 0.01);
        assertEquals(0.0,
                registry.get("keymaster.signing.key.seconds_to_next_rotation").gauge().value(), 0.01);
    }

    @Test
    void reportsActiveKeyAgeAndThrottlesTooOldLogUntilStateChangeOrHour() {
        AtomicReference<RotationPlanner.Plan> plan = new AtomicReference<>(tooOldPlan("kid-1"));
        when(keys.applyRotation(any(Actor.class), any(RotationPlanner.class)))
                .thenAnswer(ignored -> Uni.createFrom().item(plan.get()));
        SigningKeyRotationScheduler scheduler = scheduler();

        CapturingHandler logs = attachLogs();
        try {
            scheduler.tick().await().indefinitely();
            assertTrue(logs.text().contains("too old"), () -> "expected initial error, got: " + logs.text());
            double age = registry.get("keymaster.signing.key.age_seconds").gauge().value();
            assertEquals(Duration.ofDays(32).toSeconds(), age, 0.01);

            logs.reset();
            clock.advance(Duration.ofMinutes(30));
            scheduler.tick().await().indefinitely();
            assertFalse(logs.text().contains("too old"),
                    () -> "too-old log must be throttled within an hour, got: " + logs.text());

            logs.reset();
            clock.advance(Duration.ofMinutes(31));
            scheduler.tick().await().indefinitely();
            assertTrue(logs.text().contains("too old"),
                    () -> "too-old log must be emitted after an hour, got: " + logs.text());

            logs.reset();
            clock.advance(Duration.ofSeconds(1));
            scheduler.tick().await().indefinitely();
            assertFalse(logs.text().contains("too old"),
                    () -> "too-old log must be throttled again, got: " + logs.text());

            logs.reset();
            plan.set(tooOldPlan("kid-2"));
            scheduler.tick().await().indefinitely();
            assertTrue(logs.text().contains("too old"),
                    () -> "active key change must log immediately, got: " + logs.text());

            logs.reset();
            plan.set(new RotationPlanner.Plan(
                    new RotationPlanner.NoAction(), false, "kid-2", clock.instant().minus(Duration.ofDays(2))));
            scheduler.tick().await().indefinitely();
            assertFalse(logs.text().contains("too old"), () -> "healthy key must not log: " + logs.text());
            assertEquals(Duration.ofDays(2).toSeconds(),
                    registry.get("keymaster.signing.key.age_seconds").gauge().value(), 0.01);

            logs.reset();
            plan.set(tooOldPlan("kid-2"));
            scheduler.tick().await().indefinitely();
            assertTrue(logs.text().contains("too old"),
                    () -> "transition back to too old must log immediately, got: " + logs.text());
        } finally {
            detachLogs(logs);
        }
    }

    private SigningKeyRotationScheduler scheduler() {
        KeyLifecycle lifecycle = new KeyLifecycle(
                config.jwksPollInterval(), config.leeway(), config.maxAccessTtl());
        RotationPlanner planner = new RotationPlanner(
                clock, lifecycle, ROTATION_PERIOD, ROTATION_TOLERANCE);
        return new SigningKeyRotationScheduler(keys, planner, config, clock, metrics, vertx);
    }

    private RotationPlanner.Plan tooOldPlan(String kid) {
        return new RotationPlanner.Plan(
                new RotationPlanner.NoAction(),
                true,
                kid,
                clock.instant().minus(Duration.ofDays(32))
        );
    }

    private static CapturingHandler attachLogs() {
        CapturingHandler handler = new CapturingHandler();
        org.jboss.logmanager.LogContext.getLogContext().getLogger("").addHandler(handler);
        return handler;
    }

    private static void detachLogs(CapturingHandler handler) {
        org.jboss.logmanager.LogContext.getLogContext().getLogger("").removeHandler(handler);
    }

    private static int occurrences(String text, String fragment) {
        int count = 0;
        for (int index = text.indexOf(fragment); index >= 0; index = text.indexOf(fragment, index + 1)) {
            count++;
        }
        return count;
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

    private static final class MutableClock extends Clock {

        private Instant instant;

        private MutableClock(Instant instant) {
            this.instant = instant;
        }

        private void advance(Duration duration) {
            instant = instant.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}

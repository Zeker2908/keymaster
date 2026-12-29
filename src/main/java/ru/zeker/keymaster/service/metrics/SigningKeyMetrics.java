package ru.zeker.keymaster.service.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

@ApplicationScoped
public class SigningKeyMetrics {

    private static final String ACTIVE_KEY_AGE_GAUGE = "keymaster.signing.key.age_seconds";
    private static final String ACTIVE_KEY_ACTIVATED_AT_GAUGE = "keymaster.signing.key.activated_at_seconds";
    private static final String ACTIVE_KEY_RETIRES_AT_GAUGE = "keymaster.signing.key.retires_at_seconds";
    private static final String NEXT_KEY_ACTIVATE_AT_GAUGE = "keymaster.signing.key.next_activate_at_seconds";
    private static final String SECONDS_TO_NEXT_ROTATION_GAUGE = "keymaster.signing.key.seconds_to_next_rotation";
    private static final String ROTATION_ACTIONS_COUNTER = "keymaster.signing.rotation.actions";
    private static final String KEY_TOO_OLD_COUNTER = "keymaster.signing.key.too_old";
    private static final String FAILED_TICKS_COUNTER = "keymaster.signing.rotation.failures";
    private static final String MASTER_KEY_REENCRYPT_PENDING_GAUGE = "keymaster.master_key.reencrypt_pending";
    private static final String MASTER_KEY_REENCRYPTED_COUNTER = "keymaster.master_key.reencrypted";
    private static final String MASTER_KEY_REENCRYPT_FAILURES_COUNTER = "keymaster.master_key.reencrypt_failures";
    private static final String MASTER_KEY_REENCRYPT_TICK_FAILURES_COUNTER =
            "keymaster.master_key.reencrypt_tick_failures";

    private final MeterRegistry registry;
    private final AtomicLong masterKeyReencryptPending = new AtomicLong();
    private final AtomicReference<Double> activeKeyAgeSeconds = new AtomicReference<>(Double.NaN);
    private final AtomicReference<Double> activeKeyActivatedAtSeconds = new AtomicReference<>(Double.NaN);
    private final AtomicReference<Double> activeKeyRetiresAtSeconds = new AtomicReference<>(Double.NaN);
    private final AtomicReference<Double> nextKeyActivateAtSeconds = new AtomicReference<>(Double.NaN);
    private final AtomicReference<Double> secondsToNextRotation = new AtomicReference<>(Double.NaN);

    @Inject
    public SigningKeyMetrics(MeterRegistry registry) {
        this.registry = registry;
        Gauge.builder(ACTIVE_KEY_AGE_GAUGE, activeKeyAgeSeconds, AtomicReference::get)
                .description("Age in seconds of the active signing key")
                .register(registry);
        Gauge.builder(ACTIVE_KEY_ACTIVATED_AT_GAUGE, activeKeyActivatedAtSeconds, AtomicReference::get)
                .description("Unix timestamp in seconds when the active signing key was activated")
                .register(registry);
        Gauge.builder(ACTIVE_KEY_RETIRES_AT_GAUGE, activeKeyRetiresAtSeconds, AtomicReference::get)
                .description("Unix timestamp in seconds until which the active signing key signs tokens")
                .register(registry);
        Gauge.builder(NEXT_KEY_ACTIVATE_AT_GAUGE, nextKeyActivateAtSeconds, AtomicReference::get)
                .description("Unix timestamp in seconds when the next signing key becomes active")
                .register(registry);
        Gauge.builder(SECONDS_TO_NEXT_ROTATION_GAUGE, secondsToNextRotation, AtomicReference::get)
                .description("Seconds until the next signing key becomes active")
                .register(registry);
        Gauge.builder(MASTER_KEY_REENCRYPT_PENDING_GAUGE, masterKeyReencryptPending, AtomicLong::get)
                .description("Signing keys and active admin sessions still encrypted with a non-active master key version")
                .register(registry);
    }

    public void activeKeyAge(Duration age) {
        activeKeyAgeSeconds.set(age == null
                ? Double.NaN
                : age.toMillis() / 1000.0);
    }

    public void keySchedule(Instant activatedAt, Instant retiresAt, Instant nextActivateAt, Instant now) {
        activeKeyActivatedAtSeconds.set(epochSeconds(activatedAt));
        activeKeyRetiresAtSeconds.set(epochSeconds(retiresAt));
        nextKeyActivateAtSeconds.set(epochSeconds(nextActivateAt));
        secondsToNextRotation.set(now == null || nextActivateAt == null
                ? Double.NaN
                : Duration.between(now, nextActivateAt).toMillis() / 1000.0);
    }

    private static double epochSeconds(Instant instant) {
        return instant == null ? Double.NaN : instant.toEpochMilli() / 1000.0;
    }

    public void action(String action) {
        Counter.builder(ROTATION_ACTIONS_COUNTER)
                .description("Signing key rotation actions by type")
                .tag("action", action)
                .register(registry)
                .increment();
    }

    public void keyTooOld() {
        Counter.builder(KEY_TOO_OLD_COUNTER)
                .description("Ticks observed with an active signing key older than rotation period plus tolerance")
                .register(registry)
                .increment();
    }

    public void tickFailed() {
        Counter.builder(FAILED_TICKS_COUNTER)
                .description("Failed signing key rotation ticks")
                .register(registry)
                .increment();
    }

    public void reencryptPending(long count) {
        masterKeyReencryptPending.set(count);
    }

    public void reencrypted(int count) {
        if (count > 0) {
            Counter.builder(MASTER_KEY_REENCRYPTED_COUNTER)
                    .description("Signing keys and admin sessions re-encrypted under the active master key")
                    .register(registry)
                    .increment(count);
        }
    }

    public void reencryptFailed(int count) {
        if (count > 0) {
            Counter.builder(MASTER_KEY_REENCRYPT_FAILURES_COUNTER)
                    .description("Signing key and admin session re-encryption failures")
                    .register(registry)
                    .increment(count);
        }
    }

    public void reencryptTickFailed() {
        Counter.builder(MASTER_KEY_REENCRYPT_TICK_FAILURES_COUNTER)
                .description("Failed master key re-encryption ticks")
                .register(registry)
                .increment();
    }
}

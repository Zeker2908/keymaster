package ru.zeker.keymaster.service.key;

import io.quarkus.scheduler.Scheduled;
import io.smallrye.common.vertx.VertxContext;
import io.smallrye.mutiny.Uni;
import io.vertx.core.Context;
import io.vertx.core.Vertx;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.key.RotationPlanner;
import ru.zeker.keymaster.service.metrics.SigningKeyMetrics;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

@Slf4j
@ApplicationScoped
public class SigningKeyRotationScheduler {

    private static final Duration TOO_OLD_LOG_INTERVAL = Duration.ofHours(1);

    private final SigningKeyService keys;
    private final RotationPlanner planner;
    private final SigningKeyMetrics metrics;
    private final Clock clock;
    private final Vertx vertx;
    private final boolean enabled;
    private final Duration rotationPeriod;
    private final Duration rotationTolerance;

    private String lastTooOldKid;
    private Instant lastTooOldLogAt;

    public SigningKeyRotationScheduler(
            SigningKeyService keys,
            RotationPlanner planner,
            KeysConfig config,
            Clock clock,
            SigningKeyMetrics metrics,
            Vertx vertx
    ) {
        this.keys = keys;
        this.planner = planner;
        this.metrics = metrics;
        this.clock = clock;
        this.vertx = vertx;
        this.enabled = config.rotationSchedulerEnabled();
        this.rotationPeriod = config.rotationPeriod();
        this.rotationTolerance = config.rotationTolerance();
    }

    public Uni<Void> tick() {
        return keys.applyRotation(Actor.SCHEDULER, planner)
                .invoke(this::report)
                .replaceWithVoid();
    }

    @Scheduled(
            every = "${keymaster.keys.rotation-check-interval}",
            identity = "signing-key-rotation",
            delayed = "${keymaster.keys.rotation-initial-delay:30s}",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP
    )
    Uni<Void> scheduledTick() {
        if (!enabled) {
            return Uni.createFrom().voidItem();
        }

        Context context = VertxContext.getOrCreateDuplicatedContext(vertx);

        return Uni.createFrom().voidItem()
                .runSubscriptionOn(command -> context.runOnContext(_ -> command.run()))
                .chain(this::tick)
                .onFailure().invoke(failure -> {
                    metrics.tickFailed();
                    log.error("Scheduled signing key rotation tick failed", failure);
                })
                .onFailure().recoverWithNull();
    }

    private void report(RotationPlanner.Plan plan) {
        Instant now = clock.instant();
        updateActiveKeyMetrics(plan, now);

        if (plan.keyTooOld()) {
            metrics.keyTooOld();
            if (shouldLogTooOld(plan, now)) {
                log.error("Signing key {} is too old: active since {}, period {} plus tolerance {} exceeded",
                        plan.activeKid(), plan.activeSince(), rotationPeriod, rotationTolerance);
                lastTooOldKid = plan.activeKid();
                lastTooOldLogAt = now;
            }
        } else {
            lastTooOldKid = null;
            lastTooOldLogAt = null;
        }

        if (!plan.hasAction()) {
            return;
        }

        String action = plan.action().getClass().getSimpleName();
        metrics.action(action);
        log.info("Signing key rotation action {}: active kid={}", action, plan.activeKid());
    }

    private void updateActiveKeyMetrics(RotationPlanner.Plan plan, Instant now) {
        if (plan.activeKid() == null || plan.activeSince() == null) {
            metrics.activeKeyAge(null);
        } else {
            metrics.activeKeyAge(Duration.between(plan.activeSince(), now));
        }
        metrics.keySchedule(plan.activeSince(), plan.activeRetireAt(), plan.nextActivateAt(), now);
    }

    private boolean shouldLogTooOld(RotationPlanner.Plan plan, Instant now) {
        return lastTooOldKid == null
                || !Objects.equals(lastTooOldKid, plan.activeKid())
                || lastTooOldLogAt == null
                || !now.isBefore(lastTooOldLogAt.plus(TOO_OLD_LOG_INTERVAL));
    }
}

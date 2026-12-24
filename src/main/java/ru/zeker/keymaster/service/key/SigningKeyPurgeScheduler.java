package ru.zeker.keymaster.service.key;

import io.quarkus.scheduler.Scheduled;
import io.smallrye.common.vertx.VertxContext;
import io.smallrye.mutiny.Uni;
import io.vertx.core.Context;
import io.vertx.core.Vertx;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.config.KeysConfig;

@Slf4j
@ApplicationScoped
public class SigningKeyPurgeScheduler {

    private final SigningKeyService keys;
    private final Vertx vertx;
    private final boolean enabled;

    public SigningKeyPurgeScheduler(SigningKeyService keys, KeysConfig config, Vertx vertx) {
        this.keys = keys;
        this.vertx = vertx;
        this.enabled = config.purgeSchedulerEnabled();
    }

    public Uni<Void> tick() {
        return keys.purgeExpired().replaceWithVoid();
    }

    @Scheduled(
            every = "${keymaster.keys.purge-interval}",
            identity = "signing-key-purge",
            delayed = "${keymaster.keys.purge-initial-delay:1m}",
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
                .onFailure().invoke(failure ->
                        log.error("Scheduled signing key purge tick failed", failure))
                .onFailure().recoverWithNull();
    }
}

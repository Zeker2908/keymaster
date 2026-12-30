package ru.zeker.keymaster.service.key;

import io.quarkus.scheduler.Scheduled;
import io.smallrye.common.vertx.VertxContext;
import io.smallrye.mutiny.Uni;
import io.vertx.core.Context;
import io.vertx.core.Vertx;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.domain.key.MasterKeyReencryptionResult;
import ru.zeker.keymaster.service.metrics.SigningKeyMetrics;
import ru.zeker.keymaster.service.totp.TotpService;

@Slf4j
@ApplicationScoped
public class MasterKeyReencryptScheduler {

    private final SigningKeyService keys;
    private final AdminSessionStore sessions;
    private final TotpService totp;
    private final SigningKeyMetrics metrics;
    private final Vertx vertx;
    private final boolean enabled;

    public MasterKeyReencryptScheduler(
            SigningKeyService keys,
            AdminSessionStore sessions,
            TotpService totp,
            KeysConfig config,
            SigningKeyMetrics metrics,
            Vertx vertx
    ) {
        this.keys = keys;
        this.sessions = sessions;
        this.totp = totp;
        this.metrics = metrics;
        this.vertx = vertx;
        this.enabled = config.masterKeyReencryptSchedulerEnabled();
    }

    public Uni<Void> tick() {
        return keys.reencryptStaleKeys()
                .chain(keyResult -> sessions.reencryptStaleSessions()
                        .chain(sessionResult -> totp.reencryptStaleSecrets()
                                .map(totpResult -> combine(keyResult, sessionResult, totpResult))))
                .invoke(this::report)
                .replaceWithVoid();
    }

    @Scheduled(
            every = "${keymaster.keys.master-key-reencrypt-interval}",
            identity = "master-key-reencrypt",
            delayed = "${keymaster.keys.master-key-reencrypt-initial-delay:30s}",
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
                    metrics.reencryptTickFailed();
                    log.error("Scheduled master key re-encryption tick failed", failure);
                })
                .onFailure().recoverWithNull();
    }

    private static MasterKeyReencryptionResult combine(
            MasterKeyReencryptionResult keys,
            MasterKeyReencryptionResult sessions,
            MasterKeyReencryptionResult totp
    ) {
        return new MasterKeyReencryptionResult(
                keys.reencrypted() + sessions.reencrypted() + totp.reencrypted(),
                keys.failed() + sessions.failed() + totp.failed(),
                keys.remaining() + sessions.remaining() + totp.remaining()
        );
    }

    private void report(MasterKeyReencryptionResult result) {
        metrics.reencryptPending(result.remaining());
        metrics.reencrypted(result.reencrypted());
        metrics.reencryptFailed(result.failed());

        if (result.failed() > 0 || result.remaining() > 0) {
            log.warn("Master key re-encryption: reencrypted={}, failed={}, remaining={}",
                    result.reencrypted(), result.failed(), result.remaining());
        } else if (result.reencrypted() > 0) {
            log.info("Master key re-encryption completed: reencrypted={}",
                    result.reencrypted());
        }
    }
}

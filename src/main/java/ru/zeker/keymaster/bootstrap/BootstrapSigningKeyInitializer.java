package ru.zeker.keymaster.bootstrap;

import io.quarkus.runtime.StartupEvent;
import io.quarkus.vertx.VertxContextSupport;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.config.BootstrapConfig;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.time.Clock;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class BootstrapSigningKeyInitializer {

    private final BootstrapConfig config;
    private final SigningKeyService keys;
    private final Clock clock;

    void onStart(@Observes StartupEvent event) throws Throwable {
        if (!config.signingKey().enabled()) {
            log.info("Bootstrap signing key is disabled");
            return;
        }

        boolean created = VertxContextSupport.subscribeAndAwait(
                () -> keys.ensureInitialKey(config.signingKey().algorithm(), clock.instant())
                        .ifNoItem()
                        .after(Consts.SECONDS_30)
                        .fail());

        if (created) {
            log.info("Initial signing key created");
        } else {
            log.info("Signing key already present");
        }
    }
}

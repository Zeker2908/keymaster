package ru.zeker.keymaster.bootstrap;

import io.quarkus.runtime.StartupEvent;
import io.quarkus.vertx.VertxContextSupport;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.service.key.KeyCipher;
import ru.zeker.keymaster.service.key.SigningKeyService;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class MasterKeyStartupValidator {

    private final SigningKeyService keys;
    private final KeyCipher cipher;

    void onStart(@Observes StartupEvent event) throws Throwable {
        VertxContextSupport.subscribeAndAwait(
                () -> keys.verifyMasterKeyCoverage()
                        .ifNoItem()
                        .after(Consts.SECONDS_30)
                        .fail());

        log.info("Master key ring loaded: activeVersion={}, versions={}",
                cipher.activeVersion(), cipher.versions());
    }
}

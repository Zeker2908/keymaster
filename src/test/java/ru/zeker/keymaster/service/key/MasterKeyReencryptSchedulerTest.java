package ru.zeker.keymaster.service.key;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.smallrye.mutiny.Uni;
import io.vertx.core.Vertx;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.domain.key.MasterKeyReencryptionResult;
import ru.zeker.keymaster.service.metrics.SigningKeyMetrics;
import ru.zeker.keymaster.service.totp.TotpService;

import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class MasterKeyReencryptSchedulerTest {

    private final SigningKeyService keys = mock(SigningKeyService.class);
    private final AdminSessionStore sessions = mock(AdminSessionStore.class);
    private final TotpService totp = mock(TotpService.class);
    private final KeysConfig config = mock(KeysConfig.class);
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final SigningKeyMetrics metrics = new SigningKeyMetrics(registry);
    private final Vertx vertx = Vertx.vertx();

    @AfterEach
    void closeVertx() {
        vertx.close();
    }

    @Test
    void disabledSchedulerDoesNotReencrypt() {
        when(config.masterKeyReencryptSchedulerEnabled()).thenReturn(false);

        assertNull(scheduler().scheduledTick().await().indefinitely());

        verify(keys, never()).reencryptStaleKeys();
        verify(sessions, never()).reencryptStaleSessions();
        verify(totp, never()).reencryptStaleSecrets();
    }

    @Test
    void scheduledTickRecoversFromFailureAndLogsError() {
        when(config.masterKeyReencryptSchedulerEnabled()).thenReturn(true);
        when(keys.reencryptStaleKeys())
                .thenReturn(Uni.createFrom().failure(new IllegalStateException("database unavailable")));

        CapturingHandler logs = attachLogs();
        try {
            assertNull(scheduler().scheduledTick().await().indefinitely());
            assertTrue(logs.text().contains("Scheduled master key re-encryption tick failed"),
                    () -> "expected error log, got: " + logs.text());
        } finally {
            detachLogs(logs);
        }

        verify(sessions, never()).reencryptStaleSessions();
        verify(totp, never()).reencryptStaleSecrets();
        assertEquals(1.0, registry.get("keymaster.master_key.reencrypt_tick_failures")
                .counter().count());
    }

    @Test
    void reportsProgressAndPendingRowsForKeysAndAdminSessions() {
        when(config.masterKeyReencryptSchedulerEnabled()).thenReturn(true);
        when(keys.reencryptStaleKeys())
                .thenReturn(Uni.createFrom().item(new MasterKeyReencryptionResult(2, 0, 0)));
        when(sessions.reencryptStaleSessions())
                .thenReturn(Uni.createFrom().item(new MasterKeyReencryptionResult(1, 0, 0)));
        when(totp.reencryptStaleSecrets())
                .thenReturn(Uni.createFrom().item(new MasterKeyReencryptionResult(0, 0, 0)));

        scheduler().scheduledTick().await().indefinitely();

        verify(sessions).reencryptStaleSessions();
        verify(totp).reencryptStaleSecrets();
        assertEquals(3.0, registry.get("keymaster.master_key.reencrypted").counter().count());
        assertEquals(0.0, registry.get("keymaster.master_key.reencrypt_pending").gauge().value());
        assertEquals(0.0, registry.find("keymaster.master_key.reencrypt_failures")
                .counter() == null ? 0.0
                : registry.get("keymaster.master_key.reencrypt_failures").counter().count());
    }

    @Test
    void reportsFailuresAndRemainingRowsForKeysAndAdminSessions() {
        when(config.masterKeyReencryptSchedulerEnabled()).thenReturn(true);
        when(keys.reencryptStaleKeys())
                .thenReturn(Uni.createFrom().item(new MasterKeyReencryptionResult(0, 1, 3)));
        when(sessions.reencryptStaleSessions())
                .thenReturn(Uni.createFrom().item(new MasterKeyReencryptionResult(1, 2, 4)));
        when(totp.reencryptStaleSecrets())
                .thenReturn(Uni.createFrom().item(new MasterKeyReencryptionResult(0, 0, 0)));

        CapturingHandler logs = attachLogs();
        try {
            scheduler().tick().await().indefinitely();
            assertTrue(logs.text().contains("failed=3, remaining=7"),
                    () -> "expected re-encryption warning, got: " + logs.text());
        } finally {
            detachLogs(logs);
        }

        assertEquals(3.0, registry.get("keymaster.master_key.reencrypt_failures").counter().count());
        assertEquals(7.0, registry.get("keymaster.master_key.reencrypt_pending").gauge().value());
    }

    private MasterKeyReencryptScheduler scheduler() {
        return new MasterKeyReencryptScheduler(keys, sessions, totp, config, metrics, vertx);
    }

    private static CapturingHandler attachLogs() {
        CapturingHandler handler = new CapturingHandler();
        org.jboss.logmanager.LogContext.getLogContext().getLogger("").addHandler(handler);
        return handler;
    }

    private static void detachLogs(CapturingHandler handler) {
        org.jboss.logmanager.LogContext.getLogContext().getLogger("").removeHandler(handler);
    }

    private static final class CapturingHandler extends Handler {

        private final StringBuilder messages = new StringBuilder();

        private CapturingHandler() {
            setLevel(Level.ALL);
        }

        @Override
        public void publish(LogRecord record) {
            messages.append(record.getLevel())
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
    }
}

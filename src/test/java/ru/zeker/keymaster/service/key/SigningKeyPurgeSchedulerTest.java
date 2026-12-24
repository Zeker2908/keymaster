package ru.zeker.keymaster.service.key;

import io.smallrye.mutiny.Uni;
import io.vertx.core.Vertx;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.config.KeysConfig;

import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SigningKeyPurgeSchedulerTest {

    private final SigningKeyService keys = mock(SigningKeyService.class);
    private final KeysConfig config = mock(KeysConfig.class);
    private final Vertx vertx = Vertx.vertx();

    @AfterEach
    void closeVertx() {
        vertx.close();
    }

    @Test
    void disabledSchedulerDoesNotPurge() {
        when(config.purgeSchedulerEnabled()).thenReturn(false);

        assertNull(scheduler().scheduledTick().await().indefinitely());

        verify(keys, never()).purgeExpired();
    }

    @Test
    void scheduledPurgeRecoversFromFailureAndLogsError() {
        when(config.purgeSchedulerEnabled()).thenReturn(true);
        when(keys.purgeExpired())
                .thenReturn(Uni.createFrom().failure(new IllegalStateException("database unavailable")));

        CapturingHandler logs = attachLogs();
        try {
            assertNull(scheduler().scheduledTick().await().indefinitely());
            assertTrue(logs.text().contains("Scheduled signing key purge tick failed"),
                    () -> "expected error log, got: " + logs.text());
        } finally {
            detachLogs(logs);
        }
    }

    private SigningKeyPurgeScheduler scheduler() {
        return new SigningKeyPurgeScheduler(keys, config, vertx);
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

package ru.zeker.keymaster.admin;

import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionLimitException;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.config.AdminUiConfig;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AdminSessionStoreTest {

    private static final Instant NOW = Instant.parse("2026-12-27T12:00:00Z");

    @Test
    void tokenIdsAreStrongUrlSafeAndNeverStoredInPlaintext() {
        MutableClock clock = new MutableClock(NOW);
        AdminSessionStore store = store(clock, 10);
        String raw = store.newToken();
        assertNotNull(raw);
        assertEquals(43, raw.length());
        assertNotEquals(raw, store.newToken());

        String hash = store.hashSessionId(raw);
        assertNotNull(hash);
        assertEquals(64, hash.length());
        assertNotEquals(raw, hash);
        assertNull(store.hashSessionId("short"));
        assertNull(store.hashSessionId("invalid+/" + "a".repeat(37)));

        AdminSession session = session(hash, NOW.plus(Duration.ofHours(1)));
        store.register(session);
        assertTrue(store.find(raw).isPresent());
        assertEquals(raw.length(), store.newToken().length());
    }

    @Test
    void registrationEnforcesBoundAndRemovalWorks() {
        MutableClock clock = new MutableClock(NOW);
        AdminSessionStore store = store(clock, 2);
        String firstRaw = store.newToken();
        String secondRaw = store.newToken();
        store.register(session(store.hashSessionId(firstRaw), NOW.plus(Duration.ofHours(1))));
        store.register(session(store.hashSessionId(secondRaw), NOW.plus(Duration.ofHours(1))));
        assertThrows(AdminSessionLimitException.class,
                () -> store.register(session(store.hashSessionId(store.newToken()), NOW.plus(Duration.ofHours(1)))));

        assertTrue(store.remove(firstRaw));
        assertFalse(store.remove(firstRaw));
        assertEquals(1, store.size());
        store.register(session(store.hashSessionId(store.newToken()), NOW.plus(Duration.ofHours(1))));
        assertEquals(2, store.size());
    }

    @Test
    void expiredSessionsArePurgedAndFreeCapacity() {
        MutableClock clock = new MutableClock(NOW);
        AdminSessionStore store = store(clock, 1);
        String expiredRaw = store.newToken();
        AdminSession expired = session(store.hashSessionId(expiredRaw), NOW.plus(Duration.ofMinutes(5)));
        store.register(expired);

        clock.set(NOW.plus(Duration.ofMinutes(5)));
        assertTrue(store.find(expiredRaw).orElseThrow().isExpired(clock.instant()));
        store.register(session(store.hashSessionId(store.newToken()), clock.instant().plus(Duration.ofMinutes(5))));
        assertTrue(store.find(expiredRaw).isEmpty());
        assertEquals(1, store.size());
    }

    @Test
    void sessionRefreshAndExpirySemantics() {
        AdminSession session = session("h".repeat(64), NOW.plus(Duration.ofHours(1)));
        assertTrue(session.needsAccessRefresh(NOW.plusSeconds(110), Duration.ofSeconds(30)));
        assertFalse(session.needsAccessRefresh(NOW.plusSeconds(10), Duration.ofSeconds(30)));

        session.updateTokens(
                "new-access",
                NOW.plusSeconds(600),
                "new-refresh",
                NOW.plusSeconds(1200)
        );
        assertEquals("new-access", session.accessToken());
        assertEquals("new-refresh", session.refreshToken());
        assertFalse(session.needsAccessRefresh(NOW.plusSeconds(10), Duration.ofMinutes(2)));
        assertFalse(session.isExpired(NOW.plusSeconds(1199)));
        assertTrue(session.isExpired(NOW.plusSeconds(1200)));
        assertFalse(session.toString().contains("new-refresh"));
        assertFalse(session.toString().contains("new-access"));

        assertFalse(session.consumePasswordChangePrompt());
        session.markPasswordChangePromptPending();
        assertTrue(session.consumePasswordChangePrompt());
        assertFalse(session.consumePasswordChangePrompt());
    }

    private static AdminSessionStore store(MutableClock clock, int maxSessions) {
        AdminUiConfig config = mock(AdminUiConfig.class);
        when(config.maxSessions()).thenReturn(maxSessions);
        return new AdminSessionStore(config, new SecureRandom(), clock);
    }

    private static AdminSession session(String hash, Instant expiresAt) {
        Instant now = NOW;
        return new AdminSession(
                hash,
                UUID.randomUUID(),
                "admin",
                List.of("admin"),
                "access-token",
                now.plusSeconds(100),
                "refresh-token",
                expiresAt,
                expiresAt,
                expiresAt,
                "csrf-token",
                now
        );
    }

    private static final class MutableClock extends Clock {
        private volatile Instant now;

        private MutableClock(Instant now) {
            this.now = now;
        }

        void set(Instant now) {
            this.now = now;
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
            return now;
        }
    }
}

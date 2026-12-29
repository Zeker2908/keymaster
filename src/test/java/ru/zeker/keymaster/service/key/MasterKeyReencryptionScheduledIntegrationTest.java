package ru.zeker.keymaster.service.key;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.vertx.core.buffer.Buffer;
import io.vertx.mutiny.sqlclient.Tuple;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionCipher;
import ru.zeker.keymaster.admin.session.AdminSessionSecrets;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.domain.key.EncryptedKey;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestProfile(MasterKeyReencryptionScheduledIntegrationTest.Profile.class)
class MasterKeyReencryptionScheduledIntegrationTest extends SigningKeyIntegrationTestBase {

    @Inject
    KeyCipher cipher;

    @Inject
    AdminSessionStore sessions;

    @Test
    void scheduledTickReencryptsStaleKeyWithoutManualInvocation() throws Throwable {
        Instant now = Instant.now();
        String kid = createActiveKey(now.minus(Duration.ofDays(1)));

        StoredKey stored = loadStoredKey(kid);
        byte[] plaintext = cipher.decrypt(
                new EncryptedKey(stored.privateKeyEnc(), stored.nonce()),
                kid,
                stored.masterKeyVersion());
        KeyCipher oldCipher = new KeyCipher(
                MasterKeyRing.parse(MasterKeyReencryptionIntegrationTest.RING_1),
                new SecureRandom());
        EncryptedKey oldEncrypted = oldCipher.encrypt(plaintext, kid);

        pool.preparedQuery("""
                        UPDATE keymaster.signing_key
                        SET private_key_enc = $1,
                            nonce = $2,
                            master_key_version = 1
                        WHERE kid = $3
                        """)
                .execute(Tuple.of(
                        Buffer.buffer(oldEncrypted.ciphertext()),
                        Buffer.buffer(oldEncrypted.nonce()),
                        kid))
                .await().atMost(TIMEOUT);

        awaitMasterKeyVersion(kid, 2, Duration.ofSeconds(30));

        assertEquals(2, loadStoredKey(kid).masterKeyVersion());
        assertEquals(1L, auditCount("key.reencrypted", kid));
    }

    @Test
    void scheduledTickReencryptsStaleAdminSessionWithoutManualInvocation() throws Throwable {
        Response created = postUser(uniqueLogin(), List.of("admin"));
        assertEquals(201, created.statusCode(), created::asString);
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        String rawSessionId = sessions.newToken();
        String hash = sessions.hashSessionId(rawSessionId);
        Instant now = Instant.now();
        AdminSession session = new AdminSession(
                hash,
                userId,
                "admin",
                List.of("admin"),
                "scheduled-access",
                now.plusSeconds(300),
                "scheduled-refresh",
                now.plusSeconds(600),
                now.plusSeconds(3600),
                now.plusSeconds(600),
                "scheduled-csrf",
                now,
                now
        );
        run(() -> sessions.register(session));

        AdminSessionCipher oldCipher = new AdminSessionCipher(
                new KeyCipher(
                        MasterKeyRing.parse(MasterKeyReencryptionIntegrationTest.RING_1),
                        new SecureRandom()),
                new ObjectMapper());
        AdminSessionCipher.EncryptedSecrets oldEncrypted = oldCipher.encrypt(
                hash,
                new AdminSessionSecrets("scheduled-access", "scheduled-refresh", "scheduled-csrf"));
        pool.preparedQuery("""
                        UPDATE keymaster.admin_session
                        SET secret_ciphertext = $2,
                            secret_nonce = $3,
                            master_key_version = 1
                        WHERE session_id_hash = $1
                        """)
                .execute(Tuple.of(
                        hash,
                        Buffer.buffer(oldEncrypted.ciphertext()),
                        Buffer.buffer(oldEncrypted.nonce())))
                .await().atMost(TIMEOUT);

        awaitAdminSessionMasterKeyVersion(hash, 2, Duration.ofSeconds(30));

        AdminSession stored = run(() -> sessions.find(rawSessionId)).orElseThrow();
        assertEquals("scheduled-access", stored.accessToken());
        assertEquals("scheduled-refresh", stored.refreshToken());
        assertEquals("scheduled-csrf", stored.csrfToken());
    }

    private void awaitAdminSessionMasterKeyVersion(String hash, int expected, Duration timeout) throws InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            var row = pool.preparedQuery("""
                            SELECT master_key_version
                            FROM keymaster.admin_session
                            WHERE session_id_hash = $1
                            """)
                    .execute(Tuple.of(hash))
                    .await().atMost(TIMEOUT)
                    .iterator()
                    .next();
            if (row.getInteger("master_key_version") == expected) {
                return;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("expected admin_session master_key_version=" + expected
                + " after " + timeout);
    }

    private void awaitMasterKeyVersion(String kid, int expected, Duration timeout) throws InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            if (loadStoredKey(kid).masterKeyVersion() == expected) {
                return;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("expected master_key_version=" + expected + " after " + timeout);
    }

    public static class Profile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "keymaster.keys.master-keys", MasterKeyReencryptionIntegrationTest.RING_12,
                    "keymaster.keys.master-key-reencrypt-scheduler-enabled", "true",
                    "keymaster.keys.master-key-reencrypt-interval", "PT1S",
                    "keymaster.keys.master-key-reencrypt-initial-delay", "PT0S",
                    "keymaster.bootstrap.signing-key.enabled", "false"
            );
        }
    }
}

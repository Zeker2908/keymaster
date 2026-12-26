package ru.zeker.keymaster.service.key;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.vertx.core.buffer.Buffer;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.domain.key.EncryptedKey;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestProfile(MasterKeyReencryptionScheduledIntegrationTest.Profile.class)
class MasterKeyReencryptionScheduledIntegrationTest extends SigningKeyIntegrationTestBase {

    @Inject
    KeyCipher cipher;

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

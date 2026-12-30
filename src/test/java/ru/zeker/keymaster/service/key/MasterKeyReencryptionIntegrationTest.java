package ru.zeker.keymaster.service.key;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.vertx.core.buffer.Buffer;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionCipher;
import ru.zeker.keymaster.admin.session.AdminSessionSecrets;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.key.EncryptedKey;
import ru.zeker.keymaster.domain.key.MasterKeyReencryptionResult;
import ru.zeker.keymaster.domain.key.SigningKeyMetadata;
import ru.zeker.keymaster.service.totp.TotpSecretCipher;
import ru.zeker.keymaster.service.totp.TotpService;
import ru.zeker.keymaster.util.Secrets;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
@TestProfile(MasterKeyReencryptionIntegrationTest.Profile.class)
class MasterKeyReencryptionIntegrationTest extends SigningKeyIntegrationTestBase {

    static final String KEY_1 = "Ds3ccB4+gFE5OGiunazpLYqO2yzLxbwVIaNlWMmYex4=";
    static final String KEY_2 = Base64.getEncoder().encodeToString(filled((byte) 0x33));
    static final String RING_1 = "{\"active_version\":1,\"keys\":{\"1\":\"" + KEY_1 + "\"}}";
    static final String RING_12 = "{\"active_version\":2,\"keys\":{\"1\":\"" + KEY_1
            + "\",\"2\":\"" + KEY_2 + "\"}}";

    private static final SecureRandom RANDOM = new SecureRandom();

    @Inject
    KeyCipher cipher;

    @Inject
    AdminSessionStore sessions;

    @Inject
    TotpService totp;

    @Inject
    TotpSecretCipher totpCipher;

    @Test
    void newKeysAreEncryptedWithActiveMasterKeyVersion() throws Throwable {
        String kid = createActiveKey(Instant.now().minus(Duration.ofDays(1)));

        StoredKey stored = loadStoredKey(kid);

        assertEquals(2, stored.masterKeyVersion());
        byte[] plaintext = cipher.decrypt(
                new EncryptedKey(stored.privateKeyEnc(), stored.nonce()), kid, 2);
        try {
            assertTrue(plaintext.length > 0);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    @Test
    void reencryptsStaleKeysWithActiveKeyAndAudits() throws Throwable {
        Instant now = Instant.now();
        String kid = createActiveKey(now.minus(Duration.ofDays(1)));
        byte[] plaintext = downgradeToVersionOne(kid);
        StoredKey before = loadStoredKey(kid);

        MasterKeyReencryptionResult result = run(() -> keys.reencryptStaleKeys());

        assertEquals(1, result.reencrypted());
        assertEquals(0, result.failed());
        assertEquals(0L, result.remaining());

        StoredKey after = loadStoredKey(kid);
        assertEquals(2, after.masterKeyVersion());
        assertNotEquals(Base64.getEncoder().encodeToString(before.privateKeyEnc()),
                Base64.getEncoder().encodeToString(after.privateKeyEnc()));
        assertNotEquals(Base64.getEncoder().encodeToString(before.nonce()),
                Base64.getEncoder().encodeToString(after.nonce()));

        byte[] decrypted = cipher.decrypt(new EncryptedKey(after.privateKeyEnc(), after.nonce()), kid, 2);
        try {
            assertArrayEquals(plaintext, decrypted);
        } finally {
            Secrets.wipe(plaintext);
            Secrets.wipe(decrypted);
        }

        assertEquals(1L, auditCount("key.reencrypted", kid));
        String details = auditDetails("key.reencrypted", kid);
        assertNotNull(details);
        String normalized = details.replaceAll("\\s+", "");
        assertTrue(normalized.contains("\"old_master_key_version\":1"),
                () -> "unexpected audit details: " + details);
        assertTrue(normalized.contains("\"new_master_key_version\":2"),
                () -> "unexpected audit details: " + details);
        assertFalse(details.toLowerCase().contains("private"));
        assertFalse(details.toLowerCase().contains("nonce"));

        MasterKeyReencryptionResult second = run(() -> keys.reencryptStaleKeys());
        assertEquals(0, second.reencrypted());
        assertEquals(0, second.failed());
        assertEquals(0L, second.remaining());
        assertEquals(1L, auditCount("key.reencrypted", kid));

        var cached = run(() -> cache.get(new SigningKeyMetadata(kid, Algorithm.RS256)));
        assertEquals(kid, cached.kid());
        assertEquals(Algorithm.RS256, cached.algorithm());
    }

    @Test
    void reencryptsStaleAdminSessionSecretsWithActiveMasterKey() throws Throwable {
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
                "access-token-v1",
                now.plusSeconds(300),
                "refresh-token-v1",
                now.plusSeconds(600),
                now.plusSeconds(3600),
                now.plusSeconds(600),
                "csrf-token-v1",
                now,
                now
        );
        run(() -> sessions.register(session));

        AdminSessionCipher oldCipher = new AdminSessionCipher(
                new KeyCipher(MasterKeyRing.parse(RING_1), RANDOM),
                new ObjectMapper());
        AdminSessionCipher.EncryptedSecrets oldEncrypted = oldCipher.encrypt(
                hash,
                new AdminSessionSecrets("access-token-v1", "refresh-token-v1", "csrf-token-v1"));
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

        MasterKeyReencryptionResult result = run(() -> sessions.reencryptStaleSessions());

        assertEquals(1, result.reencrypted());
        assertEquals(0, result.failed());
        assertEquals(0L, result.remaining());

        var rows = pool.preparedQuery("""
                        SELECT master_key_version, secret_ciphertext, secret_nonce
                        FROM keymaster.admin_session
                        WHERE session_id_hash = $1
                        """)
                .execute(Tuple.of(hash))
                .await().atMost(TIMEOUT);
        var row = rows.iterator().next();
        assertEquals(2, row.getInteger("master_key_version"));
        assertNotEquals(
                Base64.getEncoder().encodeToString(oldEncrypted.ciphertext()),
                Base64.getEncoder().encodeToString(row.getBuffer("secret_ciphertext").getBytes()));
        assertNotEquals(
                Base64.getEncoder().encodeToString(oldEncrypted.nonce()),
                Base64.getEncoder().encodeToString(row.getBuffer("secret_nonce").getBytes()));

        AdminSession stored = run(() -> sessions.find(rawSessionId)).orElseThrow();
        assertEquals("access-token-v1", stored.accessToken());
        assertEquals("refresh-token-v1", stored.refreshToken());
        assertEquals("csrf-token-v1", stored.csrfToken());

        MasterKeyReencryptionResult second = run(() -> sessions.reencryptStaleSessions());
        assertEquals(0, second.reencrypted());
        assertEquals(0, second.failed());
        assertEquals(0L, second.remaining());
    }

    @Test
    void reencryptsStaleTotpSecretsWithActiveMasterKey() throws Throwable {
        Response created = postUser(uniqueLogin(), List.of());
        assertEquals(201, created.statusCode(), created::asString);
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        String secret = setupTotp(userId);

        TotpSecretCipher oldCipher = new TotpSecretCipher(
                new KeyCipher(MasterKeyRing.parse(RING_1), RANDOM));
        TotpSecretCipher.EncryptedSecret oldEncrypted = oldCipher.encrypt(userId, secret);
        downgradeTotpCredential(userId, oldEncrypted.ciphertext(), oldEncrypted.nonce());

        MasterKeyReencryptionResult result = run(() -> totp.reencryptStaleSecrets());

        assertEquals(1, result.reencrypted());
        assertEquals(0, result.failed());
        assertEquals(0L, result.remaining());

        TotpRow row = loadTotpRow(userId);
        assertEquals(2, row.masterKeyVersion());
        assertNotEquals(
                Base64.getEncoder().encodeToString(oldEncrypted.ciphertext()),
                Base64.getEncoder().encodeToString(row.ciphertext()));
        assertNotEquals(
                Base64.getEncoder().encodeToString(oldEncrypted.nonce()),
                Base64.getEncoder().encodeToString(row.nonce()));
        assertEquals(secret, totpCipher.decrypt(userId, row.ciphertext(), row.nonce(), 2));

        MasterKeyReencryptionResult second = run(() -> totp.reencryptStaleSecrets());
        assertEquals(0, second.reencrypted());
        assertEquals(0, second.failed());
        assertEquals(0L, second.remaining());
    }

    @Test
    void failedTotpSecretDecryptionLeavesRowUntouchedAndCountsFailure() throws Throwable {
        Response created = postUser(uniqueLogin(), List.of());
        assertEquals(201, created.statusCode(), created::asString);
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        setupTotp(userId);

        byte[] garbage = filled((byte) 7);
        byte[] nonce = new byte[12];
        downgradeTotpCredential(userId, garbage, nonce);

        MasterKeyReencryptionResult result = run(() -> totp.reencryptStaleSecrets());

        assertEquals(0, result.reencrypted());
        assertEquals(1, result.failed());
        assertEquals(1L, result.remaining());

        TotpRow row = loadTotpRow(userId);
        assertEquals(1, row.masterKeyVersion());
        assertArrayEquals(garbage, row.ciphertext());
        assertArrayEquals(nonce, row.nonce());
    }

    @Test
    void leavesRowsWithUnavailableVersionUntouchedAndReportsRemaining() throws Throwable {
        String kid = createActiveKey(Instant.now().minus(Duration.ofDays(1)));
        updateMasterKeyVersion(kid, 99);

        MasterKeyReencryptionResult result = run(() -> keys.reencryptStaleKeys());

        assertEquals(0, result.reencrypted());
        assertEquals(0, result.failed());
        assertEquals(1L, result.remaining());
        assertEquals(99, loadStoredKey(kid).masterKeyVersion());
        assertEquals(0L, auditCount("key.reencrypted", kid));
    }

    @Test
    void failedDecryptionLeavesRowUntouchedAndCountsFailure() throws Throwable {
        String kid = createActiveKey(Instant.now().minus(Duration.ofDays(1)));
        pool.preparedQuery("""
                        UPDATE keymaster.signing_key
                        SET private_key_enc = $1,
                            nonce = $2,
                            master_key_version = 1
                        WHERE kid = $3
                        """)
                .execute(Tuple.of(
                        Buffer.buffer(new byte[]{1, 2, 3}),
                        Buffer.buffer(new byte[12]),
                        kid))
                .await().atMost(TIMEOUT);

        MasterKeyReencryptionResult result = run(() -> keys.reencryptStaleKeys());

        assertEquals(0, result.reencrypted());
        assertEquals(1, result.failed());
        assertEquals(1L, result.remaining());
        StoredKey after = loadStoredKey(kid);
        assertEquals(1, after.masterKeyVersion());
        assertArrayEquals(new byte[]{1, 2, 3}, after.privateKeyEnc());
        assertArrayEquals(new byte[12], after.nonce());
    }

    @Test
    void shredsTerminalPrivateKeysInsteadOfReencryptingThem() throws Throwable {
        String kid = createActiveKey(Instant.now().minus(Duration.ofDays(1)));
        downgradeToVersionOne(kid);
        updateTimestamps(kid,
                Instant.now().minus(Duration.ofDays(2)),
                Instant.now().minus(Duration.ofDays(1)),
                Instant.now().minus(Duration.ofHours(1)),
                null,
                null);

        MasterKeyReencryptionResult result = run(() -> keys.reencryptStaleKeys());

        assertEquals(0, result.reencrypted());
        assertEquals(0, result.failed());
        assertEquals(0L, result.remaining());
        StoredKey after = loadStoredKey(kid);
        assertEquals(1, after.masterKeyVersion());
        assertNull(after.privateKeyEnc());
        assertNull(after.nonce());
        assertEquals(0L, auditCount("key.reencrypted", kid));
    }

    @Test
    void startupCoverageCheckIgnoresTerminalKeysAwaitingShredding() throws Throwable {
        String kid = createActiveKey(Instant.now().minus(Duration.ofDays(1)));
        updateMasterKeyVersion(kid, 99);
        updateTimestamps(kid,
                Instant.now().minus(Duration.ofDays(2)),
                Instant.now().minus(Duration.ofDays(1)),
                Instant.now().minus(Duration.ofHours(1)),
                null,
                null);

        runVoid(() -> keys.verifyMasterKeyCoverage());

        MasterKeyReencryptionResult result = run(() -> keys.reencryptStaleKeys());
        assertEquals(0, result.reencrypted());
        assertEquals(0L, result.remaining());
        assertNull(loadStoredKey(kid).privateKeyEnc());
    }

    @Test
    void startupCoverageCheckRejectsUnavailableMasterKeyVersion() throws Throwable {
        String kid = createActiveKey(Instant.now().minus(Duration.ofDays(1)));
        updateMasterKeyVersion(kid, 99);

        Throwable failure = runFailure(() -> keys.verifyMasterKeyCoverage());
        IllegalStateException cause = findCause(failure, IllegalStateException.class);

        assertNotNull(cause);
        assertTrue(cause.getMessage().contains("master_key_version 99 unavailable"),
                () -> "unexpected message: " + cause.getMessage());
    }

    private String setupTotp(UUID userId) {
        Response setup = given()
                .header(USER_ID_HEADER, userId.toString())
                .contentType(ContentType.JSON)
                .body(Map.of("password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/totp/setup");
        assertEquals(200, setup.statusCode(), setup::asString);
        return setup.jsonPath().getString("secret");
    }

    private void downgradeTotpCredential(UUID userId, byte[] ciphertext, byte[] nonce) {
        pool.preparedQuery("""
                        UPDATE keymaster.totp_credential
                        SET secret_ciphertext = $2,
                            secret_nonce = $3,
                            master_key_version = 1
                        WHERE principal_id = $1
                        """)
                .execute(Tuple.of(userId, Buffer.buffer(ciphertext), Buffer.buffer(nonce)))
                .await().atMost(TIMEOUT);
    }

    private TotpRow loadTotpRow(UUID userId) {
        var row = pool.preparedQuery("""
                        SELECT master_key_version, secret_ciphertext, secret_nonce
                        FROM keymaster.totp_credential
                        WHERE principal_id = $1
                        """)
                .execute(Tuple.of(userId))
                .await().atMost(TIMEOUT)
                .iterator()
                .next();
        return new TotpRow(
                row.getInteger("master_key_version"),
                row.getBuffer("secret_ciphertext").getBytes(),
                row.getBuffer("secret_nonce").getBytes()
        );
    }

    private byte[] downgradeToVersionOne(String kid) throws Throwable {
        StoredKey stored = loadStoredKey(kid);
        byte[] plaintext = cipher.decrypt(
                new EncryptedKey(stored.privateKeyEnc(), stored.nonce()),
                kid,
                stored.masterKeyVersion());

        KeyCipher oldCipher = new KeyCipher(MasterKeyRing.parse(RING_1), RANDOM);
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
        return plaintext;
    }

    private void updateMasterKeyVersion(String kid, int version) {
        pool.preparedQuery("""
                        UPDATE keymaster.signing_key
                        SET master_key_version = $2
                        WHERE kid = $1
                        """)
                .execute(Tuple.of(kid, version))
                .await().atMost(TIMEOUT);
    }

    private static byte[] filled(byte value) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, value);
        return bytes;
    }

    private record TotpRow(int masterKeyVersion, byte[] ciphertext, byte[] nonce) {
    }

    public static class Profile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "keymaster.keys.master-keys", RING_12,
                    "keymaster.bootstrap.signing-key.enabled", "false"
            );
        }
    }
}

package ru.zeker.keymaster.service.key;

import com.nimbusds.jose.jwk.JWKSet;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.key.KeyHeader;
import ru.zeker.keymaster.domain.key.SigningKeyView;
import ru.zeker.keymaster.domain.key.KeyTimeline;
import ru.zeker.keymaster.domain.key.codec.RsaKeyCodec;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.jwk.JwksBuilder;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
@TestProfile(DisallowedAlgorithmIntegrationTest.Profile.class)
class DisallowedAlgorithmIntegrationTest extends SigningKeyIntegrationTestBase {

    @Inject
    JwksBuilder jwksBuilder;

    @Test
    void creationRejectsDisallowedAlgorithmWithoutSideEffects() throws Throwable {
        Instant now = Instant.now();
        createActiveKey(now.minus(Duration.ofDays(2)), Algorithm.ES256);
        long keysBefore = count("SELECT count(*) AS c FROM keymaster.signing_key");
        long keyAuditsBefore = count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE target_type = 'signing_key'
                """);

        KeyMasterException serviceFailure = findCause(
                runFailure(() -> keys.scheduleSuccessor(Actor.SYSTEM, Algorithm.RS256, null)),
                KeyMasterException.class);
        assertNotNull(serviceFailure);
        assertEquals(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED, serviceFailure.getCode());

        KeyMasterException directFailure = findCause(
                runFailure(() -> keys.createKey(
                        Actor.SYSTEM,
                        KeyTimeline.scheduled(now.plus(Duration.ofMinutes(20)), now.plus(Duration.ofMinutes(30))),
                        Algorithm.RS256)),
                KeyMasterException.class);
        assertNotNull(directFailure);
        assertEquals(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED, directFailure.getCode());

        adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of("algorithm", "RS256"))
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(400)
                .body("error", equalToErrorCode(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED));

        assertEquals(keysBefore, count("SELECT count(*) AS c FROM keymaster.signing_key"));
        assertEquals(keyAuditsBefore, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE target_type = 'signing_key'
                """));

        SigningKeyView successor = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));
        assertEquals(Algorithm.ES256, successor.algorithm());
        assertEquals("PLANNED", successor.state().name());
    }

    @Test
    void disallowedPublishedKeyIsExcludedFromJwksAndLogsError() throws Throwable {
        Instant now = Instant.now();
        String allowedKid = createActiveKey(now.minus(Duration.ofHours(2)), Algorithm.ES256);
        String disallowedKid = insertDisallowedPublishedRsaKey(now);

        CapturingHandler logs = new CapturingHandler();
        org.jboss.logmanager.Logger logger =
                org.jboss.logmanager.LogContext.getLogContext().getLogger("");
        logger.addHandler(logs);
        try {
            List<KeyHeader> published = run(() -> keys.listPublished(now));
            assertEquals(List.of(allowedKid), published.stream().map(KeyHeader::kid).toList());

            JWKSet jwks = run(() -> jwksBuilder.getJwks());
            assertEquals(1, jwks.getKeys().size());
            assertNotNull(jwks.getKeyByKeyId(allowedKid));
            assertNull(jwks.getKeyByKeyId(disallowedKid));

            String text = logs.text();
            assertTrue(text.contains("ERROR"), () -> "expected ERROR log, got: " + text);
            assertTrue(text.contains(disallowedKid), () -> "expected kid in ERROR log, got: " + text);
            assertTrue(text.contains("disallowed algorithm"),
                    () -> "expected disallowed algorithm message, got: " + text);
            assertFalse(text.contains("private"), () -> "log must not contain private material: " + text);
        } finally {
            logger.removeHandler(logs);
        }
    }

    private static org.hamcrest.Matcher<String> equalToErrorCode(ErrorCode code) {
        return org.hamcrest.Matchers.equalTo(code.name());
    }

    private String insertDisallowedPublishedRsaKey(Instant now) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        byte[] spki = RsaKeyCodec.toSpki(keyPair.getPublic());

        String kid = (UUID.randomUUID().toString() + UUID.randomUUID().toString())
                .replace("-", "")
                .substring(0, 43);
        Instant publishAt = now.minus(Duration.ofHours(5));
        Instant activateAt = now.minus(Duration.ofHours(4));
        Instant retireAt = now.minus(Duration.ofHours(3));
        Instant removeAt = now.plus(Duration.ofHours(1));

        pool.preparedQuery("""
                        INSERT INTO keymaster.signing_key (
                            kid, alg, public_key, private_key_enc, nonce, master_key_version,
                            created_at, publish_at, activate_at, retire_at, remove_at, revoked_at
                        )
                        VALUES (
                            $1, 'RS256', $2::bytea, $3::bytea, $4::bytea, 1,
                            $5::timestamptz, $6::timestamptz, $7::timestamptz,
                            $8::timestamptz, $9::timestamptz, NULL
                        )
                        """)
                .execute(io.vertx.mutiny.sqlclient.Tuple.from(new Object[]{
                        kid,
                        io.vertx.core.buffer.Buffer.buffer(spki),
                        io.vertx.core.buffer.Buffer.buffer(new byte[]{1, 2, 3}),
                        io.vertx.core.buffer.Buffer.buffer(new byte[12]),
                        OffsetDateTime.ofInstant(now, ZoneOffset.UTC),
                        OffsetDateTime.ofInstant(publishAt, ZoneOffset.UTC),
                        OffsetDateTime.ofInstant(activateAt, ZoneOffset.UTC),
                        OffsetDateTime.ofInstant(retireAt, ZoneOffset.UTC),
                        OffsetDateTime.ofInstant(removeAt, ZoneOffset.UTC)
                }))
                .await().atMost(TIMEOUT);

        StoredKey stored = loadStoredKey(kid);
        assertEquals("RS256", stored.alg());
        return kid;
    }

    public static class Profile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "keymaster.signing.algorithm", "ES256",
                    "keymaster.signing.allowed-algorithms", "ES256",
                    "keymaster.bootstrap.signing-key.algorithm", "ES256"
            );
        }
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
                    .append(record.getLoggerName())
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

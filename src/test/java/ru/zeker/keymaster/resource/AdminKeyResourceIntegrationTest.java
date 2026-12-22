package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.domain.key.KeyState;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class AdminKeyResourceIntegrationTest extends SigningKeyIntegrationTestBase {

    @Test
    void listReturnsMetadataAndComputedStateWithoutKeyMaterial() throws Throwable {
        Instant now = Instant.now();
        String activeKid = createActiveKey(now.minus(Duration.ofDays(2)));
        UUID actorId = UUID.randomUUID();

        Response response = given()
                .header(USER_ID_HEADER, actorId.toString())
                .header(USER_ROLES_HEADER, "admin")
                .when()
                .get("/v1/admin/keys");

        response.then()
                .statusCode(200)
                .body("$", hasSize(1))
                .body("[0].kid", equalTo(activeKid))
                .body("[0].algorithm", notNullValue())
                .body("[0].state", equalTo("ACTIVE"))
                .body("[0].publishAt", notNullValue())
                .body("[0].activateAt", notNullValue())
                .body("[0].createdAt", notNullValue());

        Map<String, Object> item = response.jsonPath().getMap("[0]");
        assertEquals(
                List.of("kid", "algorithm", "state", "publishAt", "activateAt",
                        "retireAt", "removeAt", "revokedAt", "createdAt"),
                List.copyOf(item.keySet()));
        String body = response.asString();
        assertFalse(body.contains("private"));
        assertFalse(body.contains("nonce"));
        assertFalse(body.contains("publicKey"));
        StoredKey stored = loadStoredKey(activeKid);
        assertFalse(body.contains(java.util.Base64.getEncoder().encodeToString(stored.privateKeyEnc())));
        assertFalse(body.contains(java.util.Base64.getEncoder().encodeToString(stored.nonce())));
    }

    @Test
    void createSuccessorReturns201AndConflictOnDuplicate() throws Throwable {
        createActiveKey(Instant.now().minus(Duration.ofDays(2)));
        UUID actorId = UUID.randomUUID();

        Response created = admin(actorId)
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys");

        created.then()
                .statusCode(201)
                .body("kid", notNullValue())
                .body("algorithm", equalTo("RS256"))
                .body("state", equalTo("PLANNED"));

        String kid = created.jsonPath().getString("kid");
        assertEquals(2L, count("SELECT count(*) AS c FROM keymaster.signing_key"));
        assertEquals(1L, auditCount("key.created", kid));
        assertEquals(actorId, auditActorId("key.created", kid));

        admin(actorId)
                .contentType(ContentType.JSON)
                .body(Map.of("algorithm", "ES256"))
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(409)
                .body("error", equalTo("KEY_SUCCESSOR_EXISTS"));

        assertEquals(2L, count("SELECT count(*) AS c FROM keymaster.signing_key"));
        assertEquals(1L, auditCount("key.created", kid));
    }

    @Test
    void createSuccessorRejectsInvalidScheduleAndUnknownAlgorithm() throws Throwable {
        createActiveKey(Instant.now().minus(Duration.ofDays(2)));
        long keysBefore = count("SELECT count(*) AS c FROM keymaster.signing_key");

        adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of("activateAt", Instant.now().plusSeconds(1).toString()))
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(400)
                .body("error", equalTo("KEY_INVALID_SCHEDULE"));

        adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of("algorithm", "unknown"))
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(400);

        assertEquals(keysBefore, count("SELECT count(*) AS c FROM keymaster.signing_key"));
    }

    @Test
    void createSuccessorAcceptsExplicitAlgorithmAndActivateAt() throws Throwable {
        Instant now = Instant.now();
        String activeKid = createActiveKey(now.minus(Duration.ofDays(2)));
        Instant activateAt = now.plus(Duration.ofDays(10));
        StoredKey active = loadStoredKey(activeKid);

        Response created = adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of(
                        "algorithm", "ES256",
                        "activateAt", activateAt.toString()))
                .when()
                .post("/v1/admin/keys");

        created.then()
                .statusCode(201)
                .body("algorithm", equalTo("ES256"))
                .body("state", equalTo("PLANNED"));

        String kid = created.jsonPath().getString("kid");
        StoredKey planned = loadStoredKey(kid);
        assertEquals("ES256", planned.alg());
        assertEquals(activateAt.truncatedTo(java.time.temporal.ChronoUnit.MICROS),
                planned.activateAt().toInstant().truncatedTo(java.time.temporal.ChronoUnit.MICROS));
        StoredKey updated = loadStoredKey(activeKid);
        assertEquals(planned.activateAt().toInstant(), updated.retireAt().toInstant());
        assertEquals(planned.activateAt().toInstant().plus(lifecycle.removeDelay()),
                updated.removeAt().toInstant());
        assertEquals(activateAt.truncatedTo(java.time.temporal.ChronoUnit.MICROS),
                updated.retireAt().toInstant().truncatedTo(java.time.temporal.ChronoUnit.MICROS));
        assertNotNull(active.activateAt());
    }

    @Test
    void revokeActiveWithReadySuccessorPromotesAndAudits() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        Response created = adminRequest()
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys");
        created.then().statusCode(201);
        String successorKid = created.jsonPath().getString("kid");
        backdatePublish(successorKid, now.minus(Duration.ofHours(1)));

        UUID actorId = UUID.randomUUID();
        admin(actorId)
                .contentType(ContentType.JSON)
                .body(Map.of("force", false))
                .when()
                .post("/v1/admin/keys/{kid}/revoke", oldKid)
                .then()
                .statusCode(204);

        StoredKey oldKey = loadStoredKey(oldKid);
        StoredKey promoted = loadStoredKey(successorKid);
        assertNotNull(oldKey.revokedAt());
        assertNull(promoted.revokedAt());
        assertFalse(promoted.activateAt().toInstant().isAfter(Instant.now()));

        adminRequest()
                .when()
                .get("/v1/admin/keys")
                .then()
                .statusCode(200)
                .body("find { it.kid == '" + oldKid + "' }.state", equalTo("REVOKED"))
                .body("find { it.kid == '" + successorKid + "' }.state", equalTo("ACTIVE"));

        assertEquals(1L, auditCount("key.revoked", oldKid));
        assertEquals(1L, auditCount("key.promoted", successorKid));
        assertEquals(actorId, auditActorId("key.revoked", oldKid));
        assertEquals(actorId, auditActorId("key.promoted", successorKid));
    }

    @Test
    void revokeActiveWithoutReadySuccessorReturns409() throws Throwable {
        String oldKid = createActiveKey(Instant.now().minus(Duration.ofDays(5)));
        adminRequest()
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(201);

        adminRequest()
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys/{kid}/revoke", oldKid)
                .then()
                .statusCode(409)
                .body("error", equalTo("KEY_NO_READY_SUCCESSOR"));

        assertNull(loadStoredKey(oldKid).revokedAt());
        assertEquals(0L, auditCount("key.revoked", oldKid));
    }

    @Test
    void revokeForceCreatesImmediatelyActiveKeyAndRevokesOldKeys() throws Throwable {
        String oldKid = createActiveKey(Instant.now().minus(Duration.ofDays(5)));
        Response created = adminRequest()
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys");
        created.then().statusCode(201);
        String plannedKid = created.jsonPath().getString("kid");

        adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of("force", true))
                .when()
                .post("/v1/admin/keys/{kid}/revoke", oldKid)
                .then()
                .statusCode(204);

        Instant after = Instant.now();
        List<Map<String, Object>> listed = adminRequest()
                .when()
                .get("/v1/admin/keys")
                .then()
                .statusCode(200)
                .extract()
                .jsonPath()
                .getList("$");

        assertEquals(3, listed.size());
        Map<String, Object> oldView = view(listed, oldKid);
        Map<String, Object> plannedView = view(listed, plannedKid);
        assertEquals("REVOKED", oldView.get("state"));
        assertEquals("REVOKED", plannedView.get("state"));
        String emergencyKid = listed.stream()
                .map(item -> (String) item.get("kid"))
                .filter(kid -> !kid.equals(oldKid) && !kid.equals(plannedKid))
                .findFirst()
                .orElseThrow();
        assertEquals("ACTIVE", view(listed, emergencyKid).get("state"));
        StoredKey emergency = loadStoredKey(emergencyKid);
        assertEquals(emergency.publishAt().toInstant(), emergency.activateAt().toInstant());
        assertFalse(emergency.activateAt().toInstant().isAfter(after));
        assertNotEquals(oldKid, emergencyKid);
        assertNotEquals(plannedKid, emergencyKid);

        assertEquals(1L, auditCount("key.revoked", oldKid));
        assertEquals(1L, auditCount("key.revoked", plannedKid));
        assertEquals(1L, auditCount("key.created", emergencyKid));
    }

    @Test
    void revokePlannedCancelsRotationClearsCurrentScheduleAndAllowsNextSuccessor() throws Throwable {
        String activeKid = createActiveKey(Instant.now().minus(Duration.ofDays(5)));
        Response created = adminRequest()
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys");
        created.then().statusCode(201);
        String plannedKid = created.jsonPath().getString("kid");

        adminRequest()
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys/{kid}/revoke", plannedKid)
                .then()
                .statusCode(204);

        StoredKey cancelled = loadStoredKey(plannedKid);
        StoredKey active = loadStoredKey(activeKid);
        assertNotNull(cancelled.revokedAt());
        assertNull(active.retireAt());
        assertNull(active.removeAt());

        adminRequest()
                .contentType(ContentType.JSON)
                .body("{}")
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(201)
                .body("state", equalTo("PLANNED"));
    }

    @Test
    void revokeUnknownKeyReturns404() {
        adminRequest()
                .contentType(ContentType.JSON)
                .when()
                .post("/v1/admin/keys/{kid}/revoke", "a".repeat(43))
                .then()
                .statusCode(404)
                .body("error", equalTo("KEY_NOT_FOUND"));
    }

    @Test
    void createSuccessorWithoutBodyOrContentTypeExistsConflict() throws Throwable {
        createActiveKey(Instant.now().minus(Duration.ofDays(2)));
        adminRequest()
                .contentType(ContentType.JSON)
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(201)
                .body("state", equalTo("PLANNED"));
        adminRequest()
                .contentType(ContentType.JSON)
                .when()
                .post("/v1/admin/keys")
                .then()
                .statusCode(409)
                .body("error", equalTo("KEY_SUCCESSOR_EXISTS"));
    }

    private io.restassured.specification.RequestSpecification admin(UUID actorId) {
        return given()
                .header(USER_ID_HEADER, actorId.toString())
                .header(USER_ROLES_HEADER, "admin");
    }

    private Map<String, Object> view(List<Map<String, Object>> views, String kid) {
        return views.stream()
                .filter(view -> kid.equals(view.get("kid")))
                .findFirst()
                .orElseThrow();
    }

    private UUID auditActorId(String action, String kid) {
        return pool.preparedQuery("""
                        SELECT actor_id
                        FROM keymaster.audit_log
                        WHERE target_type = 'signing_key'
                          AND action = $1
                          AND target_id = $2
                        ORDER BY id DESC
                        LIMIT 1
                        """)
                .execute(io.vertx.mutiny.sqlclient.Tuple.of(action, kid))
                .map(rows -> {
                    for (var row : rows) {
                        return row.getUUID("actor_id");
                    }
                    return null;
                })
                .await().atMost(TIMEOUT);
    }
}

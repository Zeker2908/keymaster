package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.vertx.mutiny.sqlclient.Tuple;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.domain.oauth.ClientSecrets;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class ClientResourceIntegrationTest extends IntegrationTestBase {

    @Test
    void createsClientWithRolesAndReturnsSecretOnce() {
        String roleName = uniqueRoleName();
        assertEquals(201, createRole(roleName).statusCode());

        String clientId = uniqueClientId();
        Response response = postClient(clientId, List.of(roleName));

        assertEquals(201, response.statusCode(), response.asString());
        assertEquals(clientId, response.jsonPath().getString("clientId"));
        assertEquals("CLIENT", response.jsonPath().getString("kind"));
        assertEquals("ACTIVE", response.jsonPath().getString("status"));
        assertEquals(1, response.jsonPath().getList("roles").size());
        assertEquals(roleName, response.jsonPath().getString("roles[0].name"));
        assertNotNull(response.jsonPath().getString("createdAt"));
        assertEquals("no-store", response.header("Cache-Control"));

        String id = response.jsonPath().getString("id");
        String secret = response.jsonPath().getString("clientSecret");
        assertNotNull(id);
        assertTrue(ClientSecrets.isValidFormat(secret));
        assertTrue(response.header("Location").endsWith("/v1/admin/principals/" + id));

        String storedHash = secretHash(UUID.fromString(id));
        assertNotNull(storedHash);
        assertEquals(ClientSecrets.hash(secret), storedHash);
        assertFalse(storedHash.contains(secret));
        assertTrue(ClientSecrets.verify(storedHash, secret));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal_role
                WHERE principal_id = $1
                """, UUID.fromString(id)));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'client.created'
                  AND target_type = 'client'
                  AND target_id = $1
                """, id));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'role.assigned'
                  AND target_type = 'client'
                  AND target_id = $1
                  AND details->>'role' = $2
                """, id, roleName));
    }

    @Test
    void doesNotAddAccountRoleAndAcceptsOmittedRoles() {
        String clientId = uniqueClientId();
        Response response = postClient(clientId, null);

        assertEquals(201, response.statusCode(), response.asString());
        assertEquals(0, response.jsonPath().getList("roles").size());
        assertNotNull(response.jsonPath().getString("clientSecret"));

        String id = response.jsonPath().getString("id");
        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal_role
                WHERE principal_id = $1
                """, UUID.fromString(id)));
    }

    @Test
    void duplicateClientNameAndExistingUserNameBothConflict() {
        String clientId = uniqueClientId();
        assertEquals(201, postClient(clientId, List.of()).statusCode());

        postClient(clientId, List.of())
                .then()
                .statusCode(409)
                .body("error", equalTo("PRINCIPAL_ALREADY_EXISTS"));

        String userLogin = uniqueLogin();
        postUser(userLogin, List.of()).then().statusCode(201);

        postClient(userLogin, List.of())
                .then()
                .statusCode(409)
                .body("error", equalTo("PRINCIPAL_ALREADY_EXISTS"));
    }

    @Test
    void rejectsUnknownAndForbiddenRolesWithoutPersistingClient() {
        String unknownClient = uniqueClientId();
        postClient(unknownClient, List.of("missing-" + UUID.randomUUID()))
                .then()
                .statusCode(400)
                .body("error", equalTo("UNKNOWN_ROLE"));
        assertEquals(0L, principalsWithLogin(unknownClient));

        for (String forbidden : List.of("admin", "account")) {
            String clientId = uniqueClientId();
            postClient(clientId, List.of(forbidden))
                    .then()
                    .statusCode(400)
                    .body("error", equalTo("ROLE_FORBIDDEN"));
            assertEquals(0L, principalsWithLogin(clientId));
        }
    }

    @Test
    void rejectsInvalidClientRequest() {
        adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of("clientId", "Bad"))
                .when()
                .post("/v1/admin/clients")
                .then()
                .statusCode(400);

        adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of("clientId", uniqueClientId(), "roles", List.of("Bad Role")))
                .when()
                .post("/v1/admin/clients")
                .then()
                .statusCode(400);
    }

    @Test
    void rotatesSecretAndAuditsRotation() {
        Response created = createClient(List.of());
        UUID id = UUID.fromString(created.jsonPath().getString("id"));
        String clientId = created.jsonPath().getString("clientId");
        String oldSecret = created.jsonPath().getString("clientSecret");
        String oldHash = secretHash(id);

        Response rotated = adminRequest()
                .when()
                .post("/v1/admin/clients/{id}/secret", id.toString());

        rotated.then()
                .statusCode(200)
                .body("id", equalTo(id.toString()))
                .body("clientId", equalTo(clientId))
                .body("clientSecret", notNullValue());

        String newSecret = rotated.jsonPath().getString("clientSecret");
        String newHash = secretHash(id);

        assertEquals("no-store", rotated.header("Cache-Control"));
        assertTrue(ClientSecrets.isValidFormat(newSecret));
        assertNotEquals(oldSecret, newSecret);
        assertNotEquals(oldHash, newHash);
        assertEquals(ClientSecrets.hash(newSecret), newHash);
        assertFalse(ClientSecrets.verify(newHash, oldSecret));
        assertTrue(ClientSecrets.verify(newHash, newSecret));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'client.secret_rotated'
                  AND target_type = 'client'
                  AND target_id = $1
                """, id.toString()));

        String auditJson = pool.preparedQuery("""
                        SELECT details::text AS details
                        FROM keymaster.audit_log
                        WHERE action = 'client.secret_rotated'
                          AND target_id = $1
                        """)
                .execute(Tuple.of(id.toString()))
                .map(rows -> rows.iterator().next().getString("details"))
                .await().atMost(TIMEOUT);
        assertFalse(auditJson.contains(newSecret));
        assertFalse(auditJson.contains(newHash));
    }

    @Test
    void returnsNotFoundWhenRotatingUnknownOrUserPrincipal() {
        UUID unknown = UUID.randomUUID();
        adminRequest()
                .when()
                .post("/v1/admin/clients/{id}/secret", unknown.toString())
                .then()
                .statusCode(404)
                .body("error", equalTo("CLIENT_NOT_FOUND"));

        UUID userId = UUID.fromString(createUser(List.of()).jsonPath().getString("id"));
        adminRequest()
                .when()
                .post("/v1/admin/clients/{id}/secret", userId.toString())
                .then()
                .statusCode(404)
                .body("error", equalTo("CLIENT_NOT_FOUND"));

        adminRequest()
                .when()
                .post("/v1/admin/clients/not-a-uuid/secret")
                .then()
                .statusCode(400);
    }

    @Test
    void clientEndpointsRequireAdmin() {
        given()
                .contentType(ContentType.JSON)
                .header(USER_ID_HEADER, UUID.randomUUID().toString())
                .header(USER_ROLES_HEADER, "viewer")
                .body(Map.of("clientId", uniqueClientId()))
                .when()
                .post("/v1/admin/clients")
                .then()
                .statusCode(403);

        given()
                .header(USER_ID_HEADER, UUID.randomUUID().toString())
                .header(USER_ROLES_HEADER, "viewer")
                .when()
                .post("/v1/admin/clients/{id}/secret", UUID.randomUUID().toString())
                .then()
                .statusCode(403);
    }

    @Test
    void listsUsersAndClientsInPrincipalsPage() {
        String login = uniqueLogin();
        String userId = createUser(login, List.of()).jsonPath().getString("id");
        String clientId = uniqueClientId();
        String roleName = uniqueRoleName();
        assertEquals(201, createRole(roleName).statusCode());
        Response created = postClient(clientId, List.of(roleName));
        assertEquals(201, created.statusCode());
        String clientUuid = created.jsonPath().getString("id");

        Response response = adminRequest()
                .queryParam("page", 0)
                .queryParam("size", 200)
                .when()
                .get("/v1/admin/principals");

        response.then()
                .statusCode(200)
                .body("page", equalTo(0))
                .body("size", equalTo(200));

        List<Map<String, Object>> content = response.jsonPath().getList("content");
        Map<String, Object> user = content.stream()
                .filter(candidate -> userId.equals(candidate.get("id")))
                .findFirst()
                .orElseThrow(() -> new AssertionError("user '" + login + "' not found in principals page"));
        assertEquals("USER", user.get("kind"));
        assertEquals(login, user.get("login"));
        assertFalse(user.containsKey("clientId"));
        assertEquals(List.of(Map.of("name", "account")), user.get("roles"));

        Map<String, Object> client = content.stream()
                .filter(candidate -> clientUuid.equals(candidate.get("id")))
                .findFirst()
                .orElseThrow(() -> new AssertionError("client '" + clientId + "' not found in principals page"));
        assertEquals("CLIENT", client.get("kind"));
        assertEquals(clientId, client.get("login"));
        assertEquals(List.of(Map.of("name", roleName)), client.get("roles"));
        assertEquals("ACTIVE", client.get("status"));
    }

    @Test
    void getsUserAndClientAsPrincipal() {
        String login = uniqueLogin();
        String userId = createUser(login, List.of()).jsonPath().getString("id");
        String clientId = uniqueClientId();
        Response created = postClient(clientId, List.of());
        assertEquals(201, created.statusCode());
        String clientUuid = created.jsonPath().getString("id");

        adminRequest()
                .when()
                .get("/v1/admin/principals/{id}", userId)
                .then()
                .statusCode(200)
                .body("id", equalTo(userId))
                .body("kind", equalTo("USER"))
                .body("login", equalTo(login));

        adminRequest()
                .when()
                .get("/v1/admin/principals/{id}", clientUuid)
                .then()
                .statusCode(200)
                .body("id", equalTo(clientUuid))
                .body("kind", equalTo("CLIENT"))
                .body("login", equalTo(clientId));

        adminRequest()
                .when()
                .get("/v1/admin/principals/{id}", UUID.randomUUID().toString())
                .then()
                .statusCode(404)
                .body("error", equalTo("PRINCIPAL_NOT_FOUND"));

        adminRequest()
                .when()
                .get("/v1/admin/principals/not-a-uuid")
                .then()
                .statusCode(400);
    }

    @Test
    void userPasswordEndpointDoesNotModifyClients() {
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("id");
        String hashBefore = secretHash(UUID.fromString(clientId));

        adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of(
                        "currentPassword", VALID_PASSWORD,
                        "newPassword", VALID_PASSWORD
                ))
                .when()
                .put("/v1/admin/users/{id}/password", clientId)
                .then()
                .statusCode(404)
                .body("error", equalTo("USER_NOT_FOUND"));

        assertEquals(hashBefore, secretHash(UUID.fromString(clientId)));
    }

    @Test
    void assignsAndRevokesClientRoleThroughPrincipalsEndpoint() {
        String roleName = uniqueRoleName();
        assertEquals(201, createRole(roleName).statusCode());
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("id");
        UUID id = UUID.fromString(clientId);

        adminRequest()
                .when()
                .put("/v1/admin/principals/{id}/roles/{role}", clientId, roleName)
                .then()
                .statusCode(204);

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal_role pr
                JOIN keymaster.role r ON r.id = pr.role_id
                WHERE pr.principal_id = $1
                  AND r.name = $2
                """, id, roleName));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'role.assigned'
                  AND target_type = 'client'
                  AND target_id = $1
                  AND details->>'role' = $2
                """, clientId, roleName));

        adminRequest()
                .when()
                .delete("/v1/admin/principals/{id}/roles/{role}", clientId, roleName)
                .then()
                .statusCode(204);

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal_role pr
                JOIN keymaster.role r ON r.id = pr.role_id
                WHERE pr.principal_id = $1
                  AND r.name = $2
                """, id, roleName));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'role.revoked'
                  AND target_type = 'client'
                  AND target_id = $1
                  AND details->>'role' = $2
                """, clientId, roleName));
    }

    @Test
    void rejectsForbiddenRolesWhenAssigningToClient() {
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("id");

        for (String forbidden : List.of("admin", "account")) {
            adminRequest()
                    .when()
                    .put("/v1/admin/principals/{id}/roles/{role}", clientId, forbidden)
                    .then()
                    .statusCode(400)
                    .body("error", equalTo("ROLE_FORBIDDEN"));
        }
    }

    @Test
    void disablesAndEnablesClientThroughPrincipalsEndpoint() {
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("id");

        adminRequest()
                .when()
                .post("/v1/admin/principals/{id}/disable", clientId)
                .then()
                .statusCode(204);

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal
                WHERE id = $1
                  AND status = 'DISABLED'
                """, UUID.fromString(clientId)));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'client.disabled'
                  AND target_type = 'client'
                  AND target_id = $1
                """, clientId));

        adminRequest()
                .when()
                .post("/v1/admin/principals/{id}/enable", clientId)
                .then()
                .statusCode(204);

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal
                WHERE id = $1
                  AND status = 'ACTIVE'
                """, UUID.fromString(clientId)));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'client.enabled'
                  AND target_type = 'client'
                  AND target_id = $1
                """, clientId));
    }

    @Test
    void principalEndpointsReturnPrincipalNotFound() {
        String unknown = UUID.randomUUID().toString();

        adminRequest()
                .when()
                .put("/v1/admin/principals/{id}/roles/{role}", unknown, "admin")
                .then()
                .statusCode(404)
                .body("error", equalTo("PRINCIPAL_NOT_FOUND"));

        adminRequest()
                .when()
                .delete("/v1/admin/principals/{id}/roles/{role}", unknown, "admin")
                .then()
                .statusCode(404)
                .body("error", equalTo("PRINCIPAL_NOT_FOUND"));

        adminRequest()
                .when()
                .post("/v1/admin/principals/{id}/disable", unknown)
                .then()
                .statusCode(404)
                .body("error", equalTo("PRINCIPAL_NOT_FOUND"));

        adminRequest()
                .when()
                .post("/v1/admin/principals/{id}/enable", unknown)
                .then()
                .statusCode(404)
                .body("error", equalTo("PRINCIPAL_NOT_FOUND"));
    }

    private String uniqueRoleName() {
        return "test-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private String secretHash(UUID principalId) {
        return pool.preparedQuery("""
                        SELECT secret_hash
                        FROM keymaster.credential
                        WHERE principal_id = $1
                        """)
                .execute(Tuple.of(principalId))
                .map(rows -> rows.iterator().hasNext() ? rows.iterator().next().getString("secret_hash") : null)
                .await().atMost(TIMEOUT);
    }

    private long principalsWithLogin(String login) {
        return count("""
                SELECT count(*) AS c
                FROM keymaster.principal
                WHERE login = $1
                """, login);
    }
}

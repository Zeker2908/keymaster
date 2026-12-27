package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.TestPasswords;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
class DelegatedPasswordResetIntegrationTest extends IntegrationTestBase {

    private static final String NEW_PASSWORD = TestPasswords.strong();

    @Inject
    SigningKeyService signingKeys;

    @BeforeEach
    void ensureActiveSigningKey() throws Throwable {
        io.quarkus.vertx.VertxContextSupport.subscribeAndAwait(
                () -> signingKeys.ensureInitialKey(Algorithm.RS256, Instant.now())
                        .ifNoItem()
                        .after(TIMEOUT)
                        .fail());
    }

    @Test
    void registrarResetsPasswordWithinDelegatedScopeAndAuditsActor() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        UUID actorId = UUID.randomUUID();
        Response created = createUserAs(actorId, manager, uniqueLogin(), List.of(assignable));
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");
        UUID principalId = UUID.fromString(userId);

        String refreshToken = login(login, VALID_PASSWORD).jsonPath().getString("refreshToken");

        resetPasswordAs(actorId, manager, userId, NEW_PASSWORD)
                .then()
                .statusCode(204);

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NULL
                """, principalId));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NOT NULL
                  AND revoked_reason = 'PASSWORD_CHANGED'
                """, principalId));

        login(login, VALID_PASSWORD).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));

        login(login, NEW_PASSWORD).then()
                .statusCode(200);

        refresh(refreshToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'credentials.changed_at'
                  AND target_type = 'user'
                  AND target_id = $1
                  AND actor_id = $2
                  AND details->>'login' = $3
                """, userId, actorId, login));
    }

    @Test
    void registrarCannotResetAdminOrPartiallyDelegatedUser() {
        String manager = uniqueRole("mgr");
        String allowed = uniqueRole("allowed");
        String other = uniqueRole("other");
        delegate(manager, allowed, other);

        UUID actorId = UUID.randomUUID();

        Response adminTarget = createUser(uniqueLogin(), List.of("admin", allowed));
        String adminUserId = adminTarget.jsonPath().getString("id");
        String adminLogin = adminTarget.jsonPath().getString("login");

        resetPasswordAs(actorId, manager, adminUserId, NEW_PASSWORD)
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"));

        login(adminLogin, VALID_PASSWORD).then().statusCode(200);
        login(adminLogin, NEW_PASSWORD).then().statusCode(401);

        adminRequest()
                .when()
                .delete("/v1/admin/roles/{manager}/delegations/{assignable}", manager, other)
                .then()
                .statusCode(204);

        Response partiallyDelegated = createUser(uniqueLogin(), List.of(allowed, other));
        String partialUserId = partiallyDelegated.jsonPath().getString("id");
        String partialLogin = partiallyDelegated.jsonPath().getString("login");

        resetPasswordAs(actorId, manager, partialUserId, NEW_PASSWORD)
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"));

        login(partialLogin, VALID_PASSWORD).then().statusCode(200);
        login(partialLogin, NEW_PASSWORD).then().statusCode(401);

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'credentials.changed_at'
                  AND actor_id = $1
                """, actorId));
    }

    @Test
    void registrarWithAllTargetRolesDelegatedCanResetAfterAddingDelegation() {
        String manager = uniqueRole("mgr");
        String first = uniqueRole("first");
        String second = uniqueRole("second");
        delegate(manager, first);
        createRole(second).then().statusCode(201);

        UUID actorId = UUID.randomUUID();
        Response created = createUser(uniqueLogin(), List.of(first, second));
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");

        resetPasswordAs(actorId, manager, userId, NEW_PASSWORD)
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"));

        adminRequest()
                .when()
                .put("/v1/admin/roles/{manager}/delegations/{assignable}", manager, second)
                .then()
                .statusCode(204);

        resetPasswordAs(actorId, manager, userId, NEW_PASSWORD)
                .then()
                .statusCode(204);

        login(login, NEW_PASSWORD).then().statusCode(200);
    }

    @Test
    void registrarWithoutDelegationsIsForbidden() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");
        UUID actorId = UUID.randomUUID();

        resetPasswordAs(actorId, uniqueRole("plain"), userId, NEW_PASSWORD)
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));

        resetPasswordAs(actorId, uniqueRole("plain"), UUID.randomUUID().toString(), NEW_PASSWORD)
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));

        login(login, VALID_PASSWORD).then().statusCode(200);
        login(login, NEW_PASSWORD).then().statusCode(401);

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'credentials.changed_at'
                  AND actor_id = $1
                """, actorId));
    }

    @Test
    void deniesAccountOnlyAndMissingAndClientTargets() {
        String manager = uniqueRole("mgr");
        String allowed = uniqueRole("allowed");
        delegate(manager, allowed);
        UUID actorId = UUID.randomUUID();

        Response accountOnly = createUser(List.of());
        String accountOnlyId = accountOnly.jsonPath().getString("id");

        resetPasswordAs(actorId, manager, accountOnlyId, NEW_PASSWORD)
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"));

        resetPasswordAs(actorId, manager, UUID.randomUUID().toString(), NEW_PASSWORD)
                .then()
                .statusCode(404)
                .body("error", equalTo("USER_NOT_FOUND"));

        Response client = createClient(List.of());
        String clientId = client.jsonPath().getString("id");

        resetPasswordAs(actorId, manager, clientId, NEW_PASSWORD)
                .then()
                .statusCode(404)
                .body("error", equalTo("USER_NOT_FOUND"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'credentials.changed_at'
                  AND actor_id = $1
                """, actorId));
    }

    @Test
    void delegationRevocationTakesEffectOnTheNextReset() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        UUID actorId = UUID.randomUUID();
        Response created = createUserAs(actorId, manager, uniqueLogin(), List.of(assignable));
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");

        resetPasswordAs(actorId, manager, userId, NEW_PASSWORD)
                .then()
                .statusCode(204);

        adminRequest()
                .when()
                .delete("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable)
                .then()
                .statusCode(204);

        String secondPassword = TestPasswords.strong();
        resetPasswordAs(actorId, manager, userId, secondPassword)
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));

        login(login, NEW_PASSWORD).then().statusCode(200);
        login(login, secondPassword).then().statusCode(401);
    }

    @Test
    void invalidIdentityIsUnauthorized() {
        String userId = createUser(List.of()).jsonPath().getString("id");
        Map<String, Object> body = Map.of("newPassword", NEW_PASSWORD);

        given()
                .contentType(ContentType.JSON)
                .header(USER_ROLES_HEADER, "admin")
                .body(body)
                .when()
                .put("/v1/admin/users/{id}/password", userId)
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));

        given()
                .contentType(ContentType.JSON)
                .header(USER_ID_HEADER, "not-a-uuid")
                .header(USER_ROLES_HEADER, "admin")
                .body(body)
                .when()
                .put("/v1/admin/users/{id}/password", userId)
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));
    }

    private Response resetPasswordAs(UUID actorId, String actorRoles, String userId, String newPassword) {
        RequestSpecification request = given()
                .header(USER_ID_HEADER, actorId.toString())
                .contentType(ContentType.JSON)
                .body(Map.of("newPassword", newPassword));

        if (actorRoles != null) {
            request.header(USER_ROLES_HEADER, actorRoles);
        }

        return request.when().put("/v1/admin/users/{id}/password", userId);
    }

    private void delegate(String manager, String... assignableRoles) {
        createRole(manager).then().statusCode(201);

        for (String assignable : assignableRoles) {
            createRole(assignable).then().statusCode(201);

            adminRequest()
                    .when()
                    .put("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable)
                    .then()
                    .statusCode(204);
        }
    }

    private Response login(String login, String password) {
        return given()
                .contentType(ContentType.JSON)
                .body(Map.of("login", login, "password", password))
                .when()
                .post("/v1/auth/login");
    }

    private Response refresh(String refreshToken) {
        return given()
                .contentType(ContentType.JSON)
                .body(Map.of("refreshToken", refreshToken))
                .when()
                .post("/v1/auth/refresh");
    }

    private static String uniqueRole(String prefix) {
        return "test-" + prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }
}

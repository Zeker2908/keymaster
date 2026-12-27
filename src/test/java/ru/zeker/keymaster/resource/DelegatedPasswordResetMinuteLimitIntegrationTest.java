package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.TestPasswords;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestProfile(PasswordResetMinuteLimitTestProfile.class)
class DelegatedPasswordResetMinuteLimitIntegrationTest extends IntegrationTestBase {

    private static final String NEW_PASSWORD = TestPasswords.strong();

    @Test
    void minuteLimitCountsSuccessPolicyViolationAndUnknownTargetAttempts() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        Response created = createUser(uniqueLogin(), List.of(assignable));
        String userId = created.jsonPath().getString("id");
        UUID actorId = UUID.randomUUID();

        resetPasswordAs(actorId, manager, userId, NEW_PASSWORD)
                .then().statusCode(204);

        resetPasswordAs(actorId, manager, userId, "short")
                .then()
                .statusCode(400)
                .body("error", equalTo("PASSWORD_POLICY_VIOLATION"));

        resetPasswordAs(actorId, manager, UUID.randomUUID().toString(), NEW_PASSWORD)
                .then()
                .statusCode(404)
                .body("error", equalTo("USER_NOT_FOUND"));

        resetPasswordAs(actorId, manager, userId, NEW_PASSWORD)
                .then()
                .statusCode(429)
                .header("Retry-After", matchesPattern("[1-9][0-9]*"))
                .body("status", equalTo(429))
                .body("error", equalTo("TOO_MANY_REQUESTS"))
                .body("message", equalTo("Too many requests, try later"));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'credentials.changed_at'
                  AND actor_id = $1
                """, actorId));

        resetPasswordAs(UUID.randomUUID(), manager, userId, NEW_PASSWORD)
                .then().statusCode(204);
    }

    private Response resetPasswordAs(UUID actorId, String actorRoles, String userId, String newPassword) {
        return given()
                .header(USER_ID_HEADER, actorId.toString())
                .header(USER_ROLES_HEADER, actorRoles)
                .contentType(ContentType.JSON)
                .body(Map.of("newPassword", newPassword))
                .when()
                .put("/v1/admin/users/{id}/password", userId);
    }

    private void delegate(String manager, String assignable) {
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);

        adminRequest()
                .when()
                .put("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable)
                .then()
                .statusCode(204);
    }

    private static String uniqueRole(String prefix) {
        return "test-" + prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }
}

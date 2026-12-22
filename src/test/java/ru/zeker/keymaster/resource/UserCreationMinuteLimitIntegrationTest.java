package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.matchesPattern;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestProfile(UserCreationMinuteLimitTestProfile.class)
class UserCreationMinuteLimitIntegrationTest extends IntegrationTestBase {

    @Test
    void minuteLimitCountsSuccessfulPolicyViolatingAndConflictingAttempts() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        String existingLogin = uniqueLogin();
        createUser(existingLogin, List.of());

        UUID actorId = UUID.randomUUID();

        postUserAs(actorId, manager, existingLogin, List.of(assignable))
                .then()
                .statusCode(409)
                .body("error", equalTo("LOGIN_ALREADY_EXISTS"));

        postWeakPassword(actorId, manager, assignable)
                .then()
                .statusCode(400)
                .body("error", equalTo("PASSWORD_POLICY_VIOLATION"));

        createUserAs(actorId, manager, uniqueLogin(), List.of(assignable));

        Response limited = postUserAs(actorId, manager, uniqueLogin(), List.of(assignable));
        limited.then()
                .statusCode(429)
                .header("Retry-After", matchesPattern("[1-9][0-9]*"))
                .body("status", equalTo(429))
                .body("error", equalTo("TOO_MANY_REQUESTS"))
                .body("message", equalTo("Too many requests, try later"));

        assertEquals(3L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE actor_id = $1
                """, actorId));

        UUID otherActor = UUID.randomUUID();
        createUserAs(otherActor, manager, uniqueLogin(), List.of(assignable));
    }

    @Test
    void forbiddenRequestDoesNotConsumeQuota() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        UUID actorId = UUID.randomUUID();

        postUserAs(actorId, manager, uniqueLogin(), List.of("admin"))
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"));

        for (int i = 0; i < 3; i++) {
            postWeakPassword(actorId, manager, assignable)
                    .then()
                    .statusCode(400)
                    .body("error", equalTo("PASSWORD_POLICY_VIOLATION"));
        }

        postWeakPassword(actorId, manager, assignable)
                .then()
                .statusCode(429)
                .body("error", equalTo("TOO_MANY_REQUESTS"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE actor_id = $1
                """, actorId));
    }

    @Test
    void adminIsNotLimited() {
        for (int i = 0; i < 5; i++) {
            createUser(List.of());
        }
    }

    private Response postWeakPassword(UUID actorId, String manager, String assignable) {
        return postUserAs(actorId, manager, Map.of(
                "login", uniqueLogin(),
                "password", "short",
                "roles", List.of(assignable)
        ));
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

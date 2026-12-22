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
@TestProfile(UserCreationDailyLimitTestProfile.class)
class UserCreationDailyLimitIntegrationTest extends IntegrationTestBase {

    @Test
    void dailyLimitCountsSuccessfulAndPolicyViolatingAttempts() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        UUID actorId = UUID.randomUUID();

        createUserAs(actorId, manager, uniqueLogin(), List.of(assignable));

        for (int i = 0; i < 2; i++) {
            postWeakPassword(actorId, manager, assignable)
                    .then()
                    .statusCode(400)
                    .body("error", equalTo("PASSWORD_POLICY_VIOLATION"));
        }

        Response limited = postUserAs(actorId, manager, uniqueLogin(), List.of(assignable));
        limited.then()
                .statusCode(429)
                .header("Retry-After", matchesPattern("8[0-9]{4}"))
                .body("status", equalTo(429))
                .body("error", equalTo("TOO_MANY_REQUESTS"));

        assertEquals(3L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE actor_id = $1
                """, actorId));

        createUserAs(UUID.randomUUID(), manager, uniqueLogin(), List.of(assignable));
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

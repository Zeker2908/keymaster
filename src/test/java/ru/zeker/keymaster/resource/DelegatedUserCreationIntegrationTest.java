package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
class DelegatedUserCreationIntegrationTest extends IntegrationTestBase {

    @Test
    void registrarCreatesUserWithDelegatedRoleAndAuditsActor() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        UUID actorId = UUID.randomUUID();
        String login = uniqueLogin();

        Response response = createUserAs(actorId, manager, login, List.of(assignable));

        response.then()
                .body("roles.size()", equalTo(2))
                .body("roles[0].name", equalTo("account"))
                .body("roles[1].name", equalTo(assignable));

        String userId = response.jsonPath().getString("id");

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.created'
                  AND target_type = 'user'
                  AND target_id = $1
                  AND actor_id = $2
                  AND details->>'login' = $3
                """, userId, actorId, login));

        assertEquals(2L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'role.assigned'
                  AND target_id = $1
                  AND actor_id = $2
                """, userId, actorId));
    }

    @Test
    void unionsDelegationsOfAllActorRolesAndTrimsHeader() {
        String firstManager = uniqueRole("mgr1");
        String firstAssignable = uniqueRole("asg1");
        String secondManager = uniqueRole("mgr2");
        String secondAssignable = uniqueRole("asg2");
        delegate(firstManager, firstAssignable);
        delegate(secondManager, secondAssignable);

        Response response = createUserAs(
                UUID.randomUUID(),
                " " + firstManager + " , " + secondManager + " ",
                uniqueLogin(),
                List.of(firstAssignable, secondAssignable));

        assertEquals(
                List.of("account", firstAssignable, secondAssignable),
                response.jsonPath().getList("roles.name"));
    }

    @Test
    void revocationTakesEffectOnTheNextRequest() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        String remaining = uniqueRole("rem");
        delegate(manager, assignable, remaining);

        UUID actorId = UUID.randomUUID();
        createUserAs(actorId, manager, uniqueLogin(), List.of(assignable, remaining));

        adminRequest()
                .when()
                .delete("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable)
                .then()
                .statusCode(204);

        String login = uniqueLogin();
        postUserAs(actorId, manager, login, List.of(assignable))
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"))
                .body("details.size()", equalTo(1))
                .body("details[0].message", equalTo(assignable));

        createUserAs(actorId, manager, uniqueLogin(), List.of(remaining));

        adminRequest()
                .when()
                .delete("/v1/admin/roles/{manager}/delegations/{assignable}", manager, remaining)
                .then()
                .statusCode(204);

        postUserAs(actorId, manager, uniqueLogin(), List.of(remaining))
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal
                WHERE login = $1
                """, login));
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

    @Test
    void deniesOnlyUndelegatedRolesAndChecksBeforeRoleExistence() {
        String manager = uniqueRole("mgr");
        String allowed = uniqueRole("allowed");
        delegate(manager, allowed);

        UUID actorId = UUID.randomUUID();
        String unknown = "missing-" + UUID.randomUUID().toString().substring(0, 8);
        String login = uniqueLogin();

        postUserAs(actorId, manager, login, List.of(allowed, unknown))
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"))
                .body("message", not(containsString(allowed)))
                .body("details.size()", equalTo(1))
                .body("details[0].field", equalTo("roles"))
                .body("details[0].message", equalTo(unknown));

        postUserAs(actorId, manager, uniqueLogin(), List.of(allowed, "admin"))
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"))
                .body("details.size()", equalTo(1))
                .body("details[0].message", equalTo("admin"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal
                WHERE login = $1
                """, login));
    }

    @Test
    void actorWithoutDelegationsIsForbiddenEvenForEmptyOrAccountRoles() {
        UUID actorId = UUID.randomUUID();
        String actorRole = uniqueRole("no-delegations");

        for (List<String> roles : List.<List<String>>of(List.of(), List.of("account"), List.of("admin"))) {
            postUserAs(actorId, actorRole, uniqueLogin(), roles)
                    .then()
                    .statusCode(403)
                    .body("error", equalTo("FORBIDDEN"));
        }

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE actor_id = $1
                """, actorId));
    }

    @Test
    void accountIsIgnoredAsDuplicateAutomaticRole() {
        String manager = uniqueRole("mgr");
        String allowed = uniqueRole("allowed");
        delegate(manager, allowed);

        UUID actorId = UUID.randomUUID();

        Response withDuplicates = createUserAs(
                actorId, manager, uniqueLogin(), List.of("account", allowed, "account"));
        assertEquals(List.of("account", allowed), withDuplicates.jsonPath().getList("roles.name"));

        Response accountOnly = createUserAs(actorId, manager, uniqueLogin(), List.of("account"));
        assertEquals(List.of("account"), accountOnly.jsonPath().getList("roles.name"));

        Response empty = createUserAs(actorId, manager, uniqueLogin(), List.of());
        assertEquals(List.of("account"), empty.jsonPath().getList("roles.name"));

        Response omitted = postUserAs(actorId, manager, Map.of(
                "login", uniqueLogin(),
                "password", VALID_PASSWORD
        ));
        omitted.then().statusCode(201).body("roles.size()", equalTo(1));
    }

    @Test
    void delegatedRoleDoesNotInheritManagerDelegations() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        postUserAs(UUID.randomUUID(), assignable, uniqueLogin(), List.of(assignable))
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));
    }

    @Test
    void roleNamesAreComparedExactlyWithoutCaseFolding() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        postUserAs(UUID.randomUUID(), manager.toUpperCase(), uniqueLogin(), List.of(assignable))
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));

        postUserAs(UUID.randomUUID(), "Admin", uniqueLogin(), List.of())
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));
    }

    @Test
    void invalidIdentityIsUnauthorizedAndRolesHeaderIsOptionalForTheFilter() {
        String login = uniqueLogin();
        Map<String, Object> body = Map.of(
                "login", login,
                "password", VALID_PASSWORD,
                "roles", List.of()
        );

        given()
                .contentType(ContentType.JSON)
                .header(USER_ROLES_HEADER, "admin")
                .body(body)
                .when()
                .post("/v1/admin/users")
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));

        given()
                .contentType(ContentType.JSON)
                .header(USER_ID_HEADER, "not-a-uuid")
                .header(USER_ROLES_HEADER, "admin")
                .body(body)
                .when()
                .post("/v1/admin/users")
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));

        given()
                .contentType(ContentType.JSON)
                .header(USER_ID_HEADER, UUID.randomUUID().toString())
                .body(body)
                .when()
                .post("/v1/admin/users")
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal
                WHERE login = $1
                """, login));
    }

    @Test
    void registrarLoginCollisionReturnsLoginAlreadyExists() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        String login = uniqueLogin();
        createUser(login, List.of());

        postUserAs(UUID.randomUUID(), manager, login, List.of(assignable))
                .then()
                .statusCode(409)
                .body("error", equalTo("LOGIN_ALREADY_EXISTS"));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.created'
                  AND details->>'login' = $1
                """, login));
    }

    @Test
    void forbiddenCreationIsNotAudited() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        delegate(manager, assignable);

        UUID actorId = UUID.randomUUID();

        postUserAs(actorId, manager, uniqueLogin(), List.of("admin"))
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE actor_id = $1
                """, actorId));
    }

    private static String uniqueRole(String prefix) {
        return "test-" + prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }
}

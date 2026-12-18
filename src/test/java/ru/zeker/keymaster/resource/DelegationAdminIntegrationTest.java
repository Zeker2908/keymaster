package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.vertx.mutiny.sqlclient.Tuple;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class DelegationAdminIntegrationTest extends IntegrationTestBase {

    @AfterEach
    void removeRoleRulesCreatedByTest() {
        pool.preparedQuery("DELETE FROM keymaster.role_rule WHERE system = false")
                .execute()
                .await().atMost(TIMEOUT);
    }

    @Test
    void requiresAdmin() {
        given()
                .when()
                .get("/v1/admin/roles/shop.registrar/delegations")
                .then()
                .statusCode(401);

        given()
                .header(USER_ID_HEADER, UUID.randomUUID().toString())
                .header(USER_ROLES_HEADER, "viewer")
                .when()
                .put("/v1/admin/roles/{manager}/delegations/{assignable}", "shop.registrar", "shop.customer")
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));
    }

    @Test
    void addsAndRemovesDelegationIdempotentlyWithAudit() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);

        putDelegation(manager, assignable).then().statusCode(204);
        putDelegation(manager, assignable).then().statusCode(204);

        adminRequest()
                .when()
                .get("/v1/admin/roles/{manager}/delegations", manager)
                .then()
                .statusCode(200)
                .body("size()", equalTo(1))
                .body("[0].name", equalTo(assignable));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.role_delegation d
                JOIN keymaster.role mr ON mr.id = d.manager_role_id
                JOIN keymaster.role ar ON ar.id = d.assignable_role_id
                WHERE mr.name = $1 AND ar.name = $2
                """, manager, assignable));

        String managerId = roleId(manager);
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'delegation.added'
                  AND target_type = 'role'
                  AND target_id = $1
                  AND details->>'manager' = $2
                  AND details->>'assignable' = $3
                """, managerId, manager, assignable));

        deleteDelegation(manager, assignable).then().statusCode(204);
        deleteDelegation(manager, assignable).then().statusCode(204);

        adminRequest()
                .when()
                .get("/v1/admin/roles/{manager}/delegations", manager)
                .then()
                .statusCode(200)
                .body("size()", equalTo(0));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'delegation.removed'
                  AND target_type = 'role'
                  AND target_id = $1
                  AND details->>'manager' = $2
                  AND details->>'assignable' = $3
                """, managerId, manager, assignable));
    }

    @Test
    void returnsNotFoundForUnknownRoles() {
        String role = uniqueRole("known");
        createRole(role).then().statusCode(201);
        String missing = uniqueRole("missing");

        putDelegation(missing, role)
                .then().statusCode(404).body("error", equalTo("ROLE_NOT_FOUND"));
        putDelegation(role, missing)
                .then().statusCode(404).body("error", equalTo("ROLE_NOT_FOUND"));
        deleteDelegation(missing, role)
                .then().statusCode(404).body("error", equalTo("ROLE_NOT_FOUND"));
        adminRequest()
                .when()
                .get("/v1/admin/roles/{manager}/delegations", missing)
                .then()
                .statusCode(404)
                .body("error", equalTo("ROLE_NOT_FOUND"));
    }

    @Test
    void rejectsSystemRoles() {
        String role = uniqueRole("plain");
        createRole(role).then().statusCode(201);

        for (String protectedRole : List.of("admin", "account")) {
            putDelegation(protectedRole, role)
                    .then().statusCode(409).body("error", equalTo("ROLE_PROTECTED"));
            putDelegation(role, protectedRole)
                    .then().statusCode(409).body("error", equalTo("ROLE_PROTECTED"));
            deleteDelegation(protectedRole, role)
                    .then().statusCode(409).body("error", equalTo("ROLE_PROTECTED"));
            adminRequest()
                    .when()
                    .get("/v1/admin/roles/{manager}/delegations", protectedRole)
                    .then()
                    .statusCode(409)
                    .body("error", equalTo("ROLE_PROTECTED"));
        }
    }

    @Test
    void rejectsSelfAndDelegationChains() {
        String a = uniqueRole("a");
        String b = uniqueRole("b");
        String c = uniqueRole("c");
        createRole(a).then().statusCode(201);
        createRole(b).then().statusCode(201);
        createRole(c).then().statusCode(201);

        putDelegation(a, a)
                .then().statusCode(409).body("error", equalTo("DELEGATION_CHAIN"));

        putDelegation(a, b).then().statusCode(204);

        // B уже назначаемая, поэтому управляющей быть не может.
        putDelegation(b, c)
                .then().statusCode(409).body("error", equalTo("DELEGATION_CHAIN"));

        // A уже управляющая, поэтому назначаемой быть не может.
        putDelegation(c, a)
                .then().statusCode(409).body("error", equalTo("DELEGATION_CHAIN"));
    }

    @Test
    void rejectsDelegationOfRoleWithAdminPathRule() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);

        addRoleRule(assignable, "GET", "/admin/**")
                .then().statusCode(201);

        putDelegation(manager, assignable)
                .then()
                .statusCode(409)
                .body("error", equalTo("DELEGATION_UNSAFE"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.role_delegation d
                JOIN keymaster.role mr ON mr.id = d.manager_role_id
                WHERE mr.name = $1
                """, manager));
    }

    @Test
    void rejectsAdminPathRuleAfterDelegation() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);
        putDelegation(manager, assignable).then().statusCode(204);

        addRoleRule(assignable, "POST", "/admin/**")
                .then()
                .statusCode(409)
                .body("error", equalTo("DELEGATION_UNSAFE"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.role_rule rr
                JOIN keymaster.role r ON r.id = rr.role_id
                WHERE r.name = $1 AND rr.system = false
                """, assignable));
    }

    @Test
    void concurrentDelegationAndAdminPathRuleLeaveSafeState() throws Exception {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);

        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            Future<Response> delegation = executor.submit(() -> {
                ready.countDown();
                start.await();
                return putDelegation(manager, assignable);
            });

            Future<Response> rule = executor.submit(() -> {
                ready.countDown();
                start.await();
                return addRoleRule(assignable, "GET", "/admin/**");
            });

            assertTrue(ready.await(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS));
            start.countDown();

            Response delegationResponse = delegation.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            Response ruleResponse = rule.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);

            boolean delegationWon = delegationResponse.statusCode() == 204
                    && ruleResponse.statusCode() == 409;
            boolean ruleWon = ruleResponse.statusCode() == 201
                    && delegationResponse.statusCode() == 409;

            assertTrue(delegationWon || ruleWon,
                    () -> "expected exactly one operation to win: delegation="
                            + delegationResponse.statusCode() + " "
                            + delegationResponse.asString()
                            + ", rule=" + ruleResponse.statusCode() + " "
                            + ruleResponse.asString());

            Response rejected = delegationWon ? ruleResponse : delegationResponse;
            assertEquals("DELEGATION_UNSAFE", rejected.jsonPath().getString("error"));
        }

        long delegationCount = count("""
                SELECT count(*) AS c
                FROM keymaster.role_delegation d
                JOIN keymaster.role mr ON mr.id = d.manager_role_id
                JOIN keymaster.role ar ON ar.id = d.assignable_role_id
                WHERE mr.name = $1 AND ar.name = $2
                """, manager, assignable);
        long adminRuleCount = count("""
                SELECT count(*) AS c
                FROM keymaster.role_rule rr
                JOIN keymaster.role r ON r.id = rr.role_id
                WHERE r.name = $1
                  AND rr.method = 'GET'
                  AND rr.path = '/admin/**'
                  AND rr.system = false
                """, assignable);

        assertEquals(1L, delegationCount + adminRuleCount,
                "exactly one of the concurrent operations must be persisted");
        assertTrue(delegationCount == 0 || adminRuleCount == 0,
                "delegated role must never have an admin-path rule: delegation="
                        + delegationCount + ", rule=" + adminRuleCount);
    }

    @Test
    void rejectsDelegationOfRoleWithPatternMatchingAdminPath() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);

        addRoleRule(assignable, "GET", "/{any}/**").then().statusCode(201);

        putDelegation(manager, assignable)
                .then()
                .statusCode(409)
                .body("error", equalTo("DELEGATION_UNSAFE"));
    }

    @Test
    void ignoresIndirectDelegationForAuthorization() {
        String manager = uniqueRole("mgr");
        String middle = uniqueRole("mid");
        String target = uniqueRole("tgt");
        createRole(manager).then().statusCode(201);
        createRole(middle).then().statusCode(201);
        createRole(target).then().statusCode(201);
        putDelegation(manager, middle).then().statusCode(204);

        // Обходим проверку API, чтобы смоделировать транзитивную цепочку в БД:
        // manager -> middle -> target. Управляющая роль не должна наследовать
        // делегации роли, которую она может назначать.
        pool.preparedQuery("""
                        INSERT INTO keymaster.role_delegation (manager_role_id, assignable_role_id)
                        SELECT m.id, t.id
                        FROM keymaster.role m, keymaster.role t
                        WHERE m.name = $1 AND t.name = $2
                        """)
                .execute(Tuple.of(middle, target))
                .await().atMost(TIMEOUT);

        adminRequest()
                .when()
                .get("/v1/admin/roles/{manager}/delegations", manager)
                .then()
                .statusCode(200)
                .body("size()", equalTo(1))
                .body("[0].name", equalTo(middle));

        UUID actor = UUID.randomUUID();
        postUserAs(actor, manager, uniqueLogin(), List.of(target))
                .then()
                .statusCode(403)
                .body("error", equalTo("ROLE_NOT_DELEGATED"));
    }

    private Response putDelegation(String manager, String assignable) {
        return adminRequest()
                .when()
                .put("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable);
    }

    private Response deleteDelegation(String manager, String assignable) {
        return adminRequest()
                .when()
                .delete("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable);
    }

    private Response addRoleRule(String role, String method, String path) {
        return adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of("method", method, "path", path))
                .when()
                .post("/v1/admin/roles/{role}/rules", role);
    }

    private String roleId(String name) {
        return pool.preparedQuery("SELECT id FROM keymaster.role WHERE name = $1")
                .execute(Tuple.of(name))
                .map(rows -> rows.iterator().next().getUUID("id").toString())
                .await().atMost(TIMEOUT);
    }

    private static String uniqueRole(String prefix) {
        return "test-" + prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }

}

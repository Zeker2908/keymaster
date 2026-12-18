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
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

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

        addRoleRule(assignable, "GET", "/api/keymaster/v1/admin/users")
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
    void acceptsAdminPathRuleAfterDelegationAndAuditsFlag() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);
        putDelegation(manager, assignable).then().statusCode(204);

        Response rule = addRoleRule(assignable, "POST", "/api/keymaster/v1/admin/users");
        rule.then().statusCode(201);

        assertEquals("true", count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'role_rule.added'
                  AND target_id = $1
                  AND details->>'admin_path' = 'true'
                """, rule.jsonPath().getString("id")) == 1L ? "true" : "false");

        Response list = adminRequest()
                .when()
                .get("/v1/admin/roles/{manager}/delegations", manager);
        list.then()
                .statusCode(200)
                .body("size()", equalTo(1))
                .body("[0].name", equalTo(assignable));
    }

    @Test
    void logsWarningWhenAdminPathRuleIsAddedToDelegatedRole() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);
        putDelegation(manager, assignable).then().statusCode(204);

        Logger root = org.jboss.logmanager.LogContext.getLogContext().getLogger("");
        CapturingHandler logs = new CapturingHandler();
        root.addHandler(logs);
        try {
            addRoleRule(assignable, "GET", "/api/keymaster/v1/admin/users")
                    .then()
                    .statusCode(201);
        } finally {
            root.removeHandler(logs);
        }

        assertTrue(logs.text().contains(assignable),
                () -> "warning should mention delegated role; logs=" + logs.text());
        assertTrue(logs.text().contains(manager),
                () -> "warning should mention manager role; logs=" + logs.text());
        assertTrue(logs.warnCount() > 0, () -> "warning must be logged at WARN; logs=" + logs.text());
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

    private static final class CapturingHandler extends Handler {

        private final StringBuilder messages = new StringBuilder();
        private int warnings;

        private CapturingHandler() {
            setLevel(Level.ALL);
        }

        @Override
        public void publish(LogRecord record) {
            if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
                warnings++;
            }
            messages.append(record.getMessage()).append('\n');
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

        private int warnCount() {
            return warnings;
        }
    }
}

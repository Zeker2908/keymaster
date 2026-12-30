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

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class RuleAdminIntegrationTest extends IntegrationTestBase {

    private static final String ADMIN_RULES = "/api/keymaster/v1/admin/**";
    private static final String LOGIN_PATH = "/api/keymaster/v1/auth/login";

    @AfterEach
    void removeRulesCreatedByTest() {
        pool.preparedQuery("DELETE FROM keymaster.role_rule WHERE system = false")
                .execute()
                .await().atMost(TIMEOUT);
        pool.preparedQuery("DELETE FROM keymaster.public_rule WHERE system = false")
                .execute()
                .await().atMost(TIMEOUT);
    }

    @Test
    void rulesEndpointReturnsGatewayContract() {
        Response response = given()
                .when()
                .get("/v1/rules?service=keymaster");

        response.then()
                .statusCode(200)
                .contentType(ContentType.JSON)
                .header("Cache-Control", "private, no-cache")
                .header("ETag", matchesPattern("\"[0-9a-f]{32}\""))
                .body("$", hasKey("public"))
                .body("$", hasKey("rules"))
                .body("public.size()", equalTo(13))
                .body("rules.admin[0].method", equalTo("*"))
                .body("rules.admin[0].path", equalTo(ADMIN_RULES))
                .body("rules.account[0].method", equalTo("POST"))
                .body("rules.account[0].path", equalTo("/api/keymaster/v1/auth/password"))
                .body("rules.account.path", hasItem("/api/keymaster/v1/auth/totp/setup"));

        Map<String, Object> document = response.jsonPath().getMap("$");
        assertEquals(List.of("public", "rules"), List.copyOf(document.keySet()));

        List<Map<String, Object>> publicRules = response.jsonPath().getList("public");
        publicRules.forEach(rule -> assertEquals(List.of("method", "path"), List.copyOf(rule.keySet())));
        assertTrue(publicRules.containsAll(List.of(
                Map.<String, Object>of("method", "GET", "path", "/api/keymaster/v1/jwks"),
                Map.<String, Object>of("method", "GET", "path", "/api/keymaster/v1/rules"))));

        Map<String, List<Map<String, Object>>> roleRules = response.jsonPath().getMap("rules");
        roleRules.values().stream()
                .flatMap(List::stream)
                .forEach(rule -> assertEquals(List.of("method", "path"), List.copyOf(rule.keySet())));
    }

    @Test
    void rulesEndpointRequiresValidService() {
        given()
                .when()
                .get("/v1/rules")
                .then()
                .statusCode(400);

        given()
                .when()
                .get("/v1/rules?service=")
                .then()
                .statusCode(400);

        given()
                .when()
                .get("/v1/rules?service=Bad_Service")
                .then()
                .statusCode(400);

        given()
                .when()
                .get("/v1/rules?service=KEYMASTER")
                .then()
                .statusCode(400);
    }

    @Test
    void rulesEndpointReturns404ForServiceWithoutRules() {
        given()
                .when()
                .get("/v1/rules?service=missing-service")
                .then()
                .statusCode(404)
                .body("error", equalTo("SERVICE_NOT_FOUND"));

        given()
                .header("If-None-Match", "*")
                .when()
                .get("/v1/rules?service=missing-service")
                .then()
                .statusCode(404)
                .body("error", equalTo("SERVICE_NOT_FOUND"));
    }

    @Test
    void rulesEndpointReturnsStableEtagForUnchangedDocument() {
        assertEquals(etag(), etag());
    }

    @Test
    void rulesEndpointReturns304ForMatchingEtag() {
        String etag = etag();

        given()
                .header("If-None-Match", etag)
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(304)
                .header("ETag", equalTo(etag))
                .header("Cache-Control", equalTo("private, no-cache"))
                .body(equalTo(""));
    }

    @Test
    void rulesEndpointAcceptsWeakListAndWildcardEtagValues() {
        String etag = etag();

        for (String value : List.of("W/" + etag, "\"stale\", " + etag, "*")) {
            given()
                    .header("If-None-Match", value)
                    .when()
                    .get("/v1/rules?service=keymaster")
                    .then()
                    .statusCode(304)
                    .header("ETag", equalTo(etag));
        }
    }

    @Test
    void rulesEndpointIgnoresStaleEtag() {
        given()
                .header("If-None-Match", "\"00000000000000000000000000000000\"")
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .header("ETag", not(equalTo("\"00000000000000000000000000000000\"")))
                .body("$", hasKey("rules"));
    }

    @Test
    void etagChangesWhenRulesAreWrittenOutsideTheApi() {
        String before = etag();

        pool.preparedQuery("""
                        INSERT INTO keymaster.public_rule (service, method, path, system)
                        VALUES ('keymaster', 'POST', '/rbac-test/migration', false)
                        """)
                .execute().await().atMost(TIMEOUT);

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .header("ETag", not(equalTo(before)))
                .body("public.path", hasItem("/rbac-test/migration"));
    }

    @Test
    void addsAndRemovesRoleRule() {
        String role = createTestRole();
        String etagBefore = etag();

        Response created = addRoleRule(role, "post", "/rbac-test/orders");

        created.then()
                .statusCode(201)
                .body("id", notNullValue())
                .body("method", equalTo("POST"))
                .body("path", equalTo("/rbac-test/orders"))
                .body("service", equalTo("keymaster"))
                .body("system", equalTo(false));

        String ruleId = created.jsonPath().getString("id");

        adminRequest()
                .when()
                .get("/v1/admin/roles/{role}/rules", role)
                .then()
                .statusCode(200)
                .body("content.size()", equalTo(1))
                .body("content[0].id", equalTo(ruleId))
                .body("content[0].service", equalTo("keymaster"))
                .body("page", equalTo(0))
                .body("size", equalTo(20))
                .body("totalElements", equalTo(1))
                .body("totalPages", equalTo(1));

        assertEquals(
                List.of(Map.of("method", "POST", "path", "/rbac-test/orders")),
                roleRules().get(role));

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .header("ETag", not(equalTo(etagBefore)));

        adminRequest()
                .when()
                .delete("/v1/admin/roles/{role}/rules/{ruleId}", role, ruleId)
                .then()
                .statusCode(204);

        adminRequest()
                .when()
                .get("/v1/admin/roles/{role}/rules", role)
                .then()
                .statusCode(200)
                .body("content.size()", equalTo(0))
                .body("totalElements", equalTo(0))
                .body("totalPages", equalTo(0));

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .body("rules", not(hasKey(role)));

        adminRequest()
                .when()
                .delete("/v1/admin/roles/{role}/rules/{ruleId}", role, ruleId)
                .then()
                .statusCode(404)
                .body("error", equalTo("RULE_NOT_FOUND"));
    }

    @Test
    void roleWithoutRulesIsAbsentFromRulesDocument() {
        String role = createTestRole();

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .body("rules", not(hasKey(role)));
    }

    @Test
    void roleRulesForProtectedRolesCannotBeChanged() {
        for (String role : List.of("admin", "account")) {
            addRoleRule(role, "GET", "/rbac-test/anything")
                    .then()
                    .statusCode(409)
                    .body("error", equalTo("ROLE_PROTECTED"));
        }

        String adminRuleId = adminRequest()
                .when()
                .get("/v1/admin/roles/{role}/rules", "admin")
                .then()
                .statusCode(200)
                .extract().jsonPath().getString("content[0].id");

        adminRequest()
                .when()
                .delete("/v1/admin/roles/{role}/rules/{ruleId}", "admin", adminRuleId)
                .then()
                .statusCode(409)
                .body("error", equalTo("ROLE_PROTECTED"));
    }

    @Test
    void systemRulesCannotBeDeleted() {
        String loginRuleId = adminRequest()
                .when()
                .get("/v1/admin/rules/public")
                .then()
                .statusCode(200)
                .body("content.find { it.path == '" + LOGIN_PATH + "' }.system", equalTo(true))
                .extract().jsonPath().getString(
                        "content.find { it.path == '" + LOGIN_PATH + "' }.id");

        adminRequest()
                .when()
                .delete("/v1/admin/rules/public/{ruleId}", loginRuleId)
                .then()
                .statusCode(409)
                .body("error", equalTo("RULE_PROTECTED"));
    }

    @Test
    void addsAndRemovesPublicRule() {
        String etagBefore = etag();

        Response created = addPublicRule("*", "/rbac-test/**");

        created.then()
                .statusCode(201)
                .body("method", equalTo("*"))
                .body("path", equalTo("/rbac-test/**"))
                .body("service", equalTo("keymaster"))
                .body("system", equalTo(false));

        String ruleId = created.jsonPath().getString("id");

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .body("public.method", hasItem("*"))
                .header("ETag", not(equalTo(etagBefore)));

        adminRequest()
                .when()
                .delete("/v1/admin/rules/public/{ruleId}", ruleId)
                .then()
                .statusCode(204);

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .body("public.path", not(hasItem("/rbac-test/**")));
    }

    @Test
    void rejectsPublicRulesOnProtectedPaths() {
        for (String path : List.of(
                "/api/keymaster/v1/admin",
                "/api/keymaster/v1/admin/users",
                "/api/keymaster/v1/admin/**",
                "/api/keymaster/v1/**",
                "/admin/x")) {
            addPublicRule("GET", path)
                    .then()
                    .statusCode(409)
                    .body("error", equalTo("RULE_PROTECTED"));
        }
    }

    @Test
    void allowsPublicRuleOnRootRulesPath() {
        addPublicRule("GET", "/rules")
                .then()
                .statusCode(201)
                .body("path", equalTo("/rules"));
    }

    @Test
    void allowsRoleRulesOnAdminPathsForNonAdminRoles() {
        String role = createTestRole();

        addRoleRule(role, "GET", "/api/keymaster/v1/admin/users")
                .then()
                .statusCode(201)
                .body("path", equalTo("/api/keymaster/v1/admin/users"));
    }

    @Test
    void rejectsInvalidRulesWithDetails() {
        addRoleRule("admin", "TRACE", "/rbac-test")
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details[0].field", equalTo("method"));

        addPublicRule("GET", "rbac-test")
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details[0].field", equalTo("path"));

        addPublicRule("GET", "/rbac-test/with:colon")
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details[0].field", equalTo("path"));

        addPublicRule(null, null)
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details.size()", equalTo(2));
    }

    @Test
    void rejectsDuplicateRule() {
        addPublicRule("GET", "/rbac-test/duplicate")
                .then()
                .statusCode(201);

        addPublicRule("get", "/rbac-test/duplicate")
                .then()
                .statusCode(409)
                .body("error", equalTo("RULE_ALREADY_EXISTS"));
    }

    @Test
    void rulesAreScopedByService() {
        String role = createTestRole();
        String rolePath = "/rbac-test/scoped-role";
        String keymasterPublic = "/rbac-test/scoped-keymaster";
        String gatekeeperPublic = "/rbac-test/scoped-gatekeeper";
        String sharedPublic = "/rbac-test/scoped-shared";

        addRoleRule(role, "keymaster", "GET", rolePath)
                .then().statusCode(201).body("service", equalTo("keymaster"));
        addRoleRule(role, "gatekeeper", "GET", rolePath)
                .then().statusCode(201).body("service", equalTo("gatekeeper"));
        addRoleRule(role, "gatekeeper", "GET", rolePath)
                .then().statusCode(409).body("error", equalTo("RULE_ALREADY_EXISTS"));

        addPublicRule("keymaster", "GET", keymasterPublic)
                .then().statusCode(201).body("service", equalTo("keymaster"));
        addPublicRule("gatekeeper", "GET", gatekeeperPublic)
                .then().statusCode(201).body("service", equalTo("gatekeeper"));
        addPublicRule("keymaster", "GET", sharedPublic)
                .then().statusCode(201);
        addPublicRule("gatekeeper", "GET", sharedPublic)
                .then().statusCode(201);
        addPublicRule("gatekeeper", "GET", sharedPublic)
                .then().statusCode(409).body("error", equalTo("RULE_ALREADY_EXISTS"));

        adminRequest()
                .when()
                .get("/v1/admin/roles/{role}/rules", role)
                .then()
                .statusCode(200)
                .body("content.size()", equalTo(2))
                .body("totalElements", equalTo(2));

        adminRequest()
                .when()
                .get("/v1/admin/roles/{role}/rules?service=gatekeeper", role)
                .then()
                .statusCode(200)
                .body("content.size()", equalTo(1))
                .body("content[0].service", equalTo("gatekeeper"))
                .body("totalElements", equalTo(1));

        adminRequest()
                .when()
                .get("/v1/admin/roles/{role}/rules?service=keymaster", role)
                .then()
                .statusCode(200)
                .body("content.size()", equalTo(1))
                .body("content[0].service", equalTo("keymaster"))
                .body("totalElements", equalTo(1));

        adminRequest()
                .when()
                .get("/v1/admin/rules/public?service=keymaster")
                .then()
                .statusCode(200)
                .body("content.path", hasItem(keymasterPublic))
                .body("content.path", hasItem(sharedPublic))
                .body("content.path", not(hasItem(gatekeeperPublic)))
                .body("content.find { it.path == '" + keymasterPublic + "' }.service",
                        equalTo("keymaster"));

        adminRequest()
                .when()
                .get("/v1/admin/rules/public?service=gatekeeper")
                .then()
                .statusCode(200)
                .body("content.path", hasItem(gatekeeperPublic))
                .body("content.path", hasItem(sharedPublic))
                .body("content.path", not(hasItem(keymasterPublic)))
                .body("content.find { it.path == '" + gatekeeperPublic + "' }.service",
                        equalTo("gatekeeper"));

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .body("public.path", hasItem(keymasterPublic))
                .body("public.path", hasItem(sharedPublic))
                .body("public.path", not(hasItem(gatekeeperPublic)))
                .body("rules." + role + ".size()", equalTo(1));

        given()
                .when()
                .get("/v1/rules?service=gatekeeper")
                .then()
                .statusCode(200)
                .body("public.path", hasItem(gatekeeperPublic))
                .body("public.path", hasItem(sharedPublic))
                .body("public.path", not(hasItem(keymasterPublic)))
                .body("rules." + role + ".size()", equalTo(1));
    }

    @Test
    void rejectsInvalidService() {
        String role = createTestRole();

        addRoleRule(role, "Bad_Service", "GET", "/rbac-test/bad-service")
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details[0].field", equalTo("service"));

        adminRequest()
                .contentType(ContentType.JSON)
                .body("{\"method\":\"GET\",\"path\":\"/rbac-test/no-service\"}")
                .when()
                .post("/v1/admin/roles/{role}/rules", role)
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details[0].field", equalTo("service"));

        addPublicRule("KEYMASTER", "GET", "/rbac-test/bad-service")
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details[0].field", equalTo("service"));
    }

    @Test
    void returnsNotFoundForUnknownRole() {
        String role = "rbac-unknown-" + UUID.randomUUID().toString().substring(0, 8);

        adminRequest()
                .when()
                .get("/v1/admin/roles/{role}/rules", role)
                .then()
                .statusCode(404)
                .body("error", equalTo("ROLE_NOT_FOUND"));

        addRoleRule(role, "GET", "/rbac-test/unknown")
                .then()
                .statusCode(404)
                .body("error", equalTo("ROLE_NOT_FOUND"));
    }

    @Test
    void adminEndpointsRequireAdmin() {
        given()
                .when()
                .get("/v1/admin/rules/public")
                .then()
                .statusCode(401);

        given()
                .header(USER_ID_HEADER, UUID.randomUUID().toString())
                .header(USER_ROLES_HEADER, "user")
                .when()
                .get("/v1/admin/rules/public")
                .then()
                .statusCode(403);
    }

    @Test
    void rulesEndpointFailsWith503ForInvalidStoredSet() {

        pool.preparedQuery("""
                        INSERT INTO keymaster.public_rule (service, method, path, system)
                        VALUES ('keymaster', 'GET', '/api/keymaster/v1/admin/leak', false)
                        """)
                .execute()
                .await().atMost(TIMEOUT);

        given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(503)
                .body("error", equalTo("RULES_UNAVAILABLE"));

        given()
                .header("If-None-Match", "*")
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(503)
                .body("error", equalTo("RULES_UNAVAILABLE"));
    }

    @Test
    void auditsBroadPublicAndAdminPathRoleRules() {
        String role = createTestRole();

        Response roleRule = addRoleRule(role, "GET", "/api/keymaster/v1/admin/users");
        roleRule.then().statusCode(201);
        assertEquals("true",
                auditFlag(roleRule.jsonPath().getString("id"), "role_rule.added", "admin_path"));

        Response publicRule = addPublicRule("*", "/rbac-test/**");
        publicRule.then().statusCode(201);
        assertEquals("true",
                auditFlag(publicRule.jsonPath().getString("id"), "public_rule.added", "broad"));
    }

    @Test
    void rejectsRoleRulesOverPerRoleLimit() {
        String role = createTestRole();

        pool.preparedQuery("""
                        INSERT INTO keymaster.role_rule (role_id, service, method, path, system)
                        SELECT r.id, 'keymaster', 'GET', '/rbac-test/' || g, false
                        FROM keymaster.role r
                        CROSS JOIN generate_series(1, 200) AS g
                        WHERE r.name = $1
                        """)
                .execute(Tuple.of(role))
                .await().atMost(TIMEOUT);

        addRoleRule(role, "GET", "/rbac-test/over-limit")
                .then()
                .statusCode(400)
                .body("error", equalTo("INVALID_RULE"))
                .body("details[0].message", containsString("200"));
    }

    @Test
    void paginatesRoleRulesAndPublicRules() {
        String role = createTestRole();
        for (int i = 0; i < 5; i++) {
            addRoleRule(role, "keymaster", "GET", "/rbac-test/page-" + i)
                    .then().statusCode(201);
        }

        adminRequest()
                .queryParam("page", 0)
                .queryParam("size", 2)
                .when()
                .get("/v1/admin/roles/{role}/rules", role)
                .then()
                .statusCode(200)
                .body("content.size()", equalTo(2))
                .body("content[0].path", equalTo("/rbac-test/page-0"))
                .body("content[1].path", equalTo("/rbac-test/page-1"))
                .body("page", equalTo(0))
                .body("size", equalTo(2))
                .body("totalElements", equalTo(5))
                .body("totalPages", equalTo(3));

        adminRequest()
                .queryParam("page", 2)
                .queryParam("size", 2)
                .when()
                .get("/v1/admin/roles/{role}/rules", role)
                .then()
                .statusCode(200)
                .body("content.size()", equalTo(1))
                .body("content[0].path", equalTo("/rbac-test/page-4"))
                .body("page", equalTo(2))
                .body("totalElements", equalTo(5))
                .body("totalPages", equalTo(3));

        for (int i = 0; i < 5; i++) {
            addPublicRule("keymaster", "GET", "/rbac-test/public-page-" + i)
                    .then().statusCode(201);
        }

        Response firstPublicPage = adminRequest()
                .queryParam("page", 0)
                .queryParam("size", 3)
                .when()
                .get("/v1/admin/rules/public");

        firstPublicPage.then()
                .statusCode(200)
                .body("content.size()", equalTo(3))
                .body("page", equalTo(0))
                .body("size", equalTo(3));

        Response secondPublicPage = adminRequest()
                .queryParam("page", 1)
                .queryParam("size", 3)
                .when()
                .get("/v1/admin/rules/public");

        secondPublicPage.then()
                .statusCode(200)
                .body("content.size()", equalTo(3))
                .body("page", equalTo(1));

        assertEquals(firstPublicPage.jsonPath().getInt("totalElements"),
                secondPublicPage.jsonPath().getInt("totalElements"));
        assertTrue(secondPublicPage.jsonPath().getInt("totalPages") >= 2);
    }

    @Test
    void rejectsInvalidRuleListPagination() {
        String role = createTestRole();

        for (String query : List.of("page=-1", "size=0", "size=201")) {
            adminRequest()
                    .when()
                    .get("/v1/admin/roles/{role}/rules?" + query, role)
                    .then()
                    .statusCode(400);

            adminRequest()
                    .when()
                    .get("/v1/admin/rules/public?" + query)
                    .then()
                    .statusCode(400);
        }
    }

    private String createTestRole() {
        String role = "rbac-test-" + UUID.randomUUID().toString().substring(0, 8);
        createRole(role).then().statusCode(201);
        return role;
    }

    private Response addRoleRule(String role, String method, String path) {
        return addRoleRule(role, "keymaster", method, path);
    }

    private Response addRoleRule(String role, String service, String method, String path) {
        return adminRequest()
                .contentType(ContentType.JSON)
                .body(ruleBody(service, method, path))
                .when()
                .post("/v1/admin/roles/{role}/rules", role);
    }

    private Response addPublicRule(String method, String path) {
        return addPublicRule("keymaster", method, path);
    }

    private Response addPublicRule(String service, String method, String path) {
        return adminRequest()
                .contentType(ContentType.JSON)
                .body(ruleBody(service, method, path))
                .when()
                .post("/v1/admin/rules/public");
    }

    private static String ruleBody(String method, String path) {
        return ruleBody("keymaster", method, path);
    }

    private static String ruleBody(String service, String method, String path) {
        StringBuilder json = new StringBuilder("{\"service\":\"").append(service).append('"');
        if (method != null) {
            json.append(",\"method\":\"").append(method).append('"');
        }
        if (path != null) {
            json.append(",\"path\":\"").append(path).append('"');
        }
        return json.append('}').toString();
    }

    private Map<String, List<Map<String, Object>>> roleRules() {
        return given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .extract().jsonPath().getMap("rules");
    }

    private String etag() {
        return given()
                .when()
                .get("/v1/rules?service=keymaster")
                .then()
                .statusCode(200)
                .extract().header("ETag");
    }

    private String auditFlag(String targetId, String action, String field) {
        return pool.preparedQuery("""
                        SELECT details ->> $3 AS flag
                        FROM keymaster.audit_log
                        WHERE action = $1
                          AND target_id = $2
                        ORDER BY at DESC
                        LIMIT 1
                        """)
                .execute(Tuple.of(action, targetId, field))
                .map(rows -> rows.iterator().next().getString("flag"))
                .await().atMost(TIMEOUT);
    }
}

package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class AdminAuthorizationMatrixIntegrationTest extends IntegrationTestBase {

    private static final String ROOT = "/api/keymaster";
    private static final String ADMIN_PREFIX = ROOT + "/v1/admin";
    private static final Set<String> METHODS = Set.of("get", "post", "put", "delete", "patch", "head", "options");

    @Test
    void registrarCanAccessOnlyCreateUserAndPasswordResetUnderAdminApi() {
        String manager = uniqueRole("mgr");
        String assignable = uniqueRole("asg");
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);
        adminRequest()
                .when()
                .put("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable)
                .then()
                .statusCode(204);

        Map<String, Object> document = given()
                .when()
                .get("/q/openapi?format=json")
                .then()
                .statusCode(200)
                .extract()
                .jsonPath()
                .getMap("$");

        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> paths = (Map<String, Map<String, Object>>) document.get("paths");

        UUID actorId = UUID.randomUUID();
        int adminOperations = 0;
        boolean createUserSeen = false;
        boolean resetPasswordSeen = false;

        for (Map.Entry<String, Map<String, Object>> pathEntry : paths.entrySet()) {
            String openApiPath = pathEntry.getKey();

            if (!openApiPath.startsWith(ADMIN_PREFIX)) {
                continue;
            }

            String path = concretePath(openApiPath.substring(ROOT.length()));

            for (String method : pathEntry.getValue().keySet()) {
                if (!METHODS.contains(method)) {
                    continue;
                }

                adminOperations++;
                Response response = call(method, path, actorId, manager, assignable);

                if ("post".equals(method) && "/v1/admin/users".equals(path)) {
                    createUserSeen = true;
                    assertEquals(201, response.statusCode(),
                            () -> "registrar must be able to create users, path=" + method + " " + path
                                    + ", response=" + response.asString());
                } else if ("put".equals(method) && path.matches("/v1/admin/users/[^/]+/password")) {
                    resetPasswordSeen = true;
                    assertEquals(404, response.statusCode(),
                            () -> "registrar must pass authorization for password reset before target lookup, path="
                                    + method + " " + path + ", response=" + response.asString());
                    assertEquals("USER_NOT_FOUND", response.jsonPath().getString("error"),
                            () -> "unexpected error for " + method + " " + path);
                } else {
                    assertEquals(403, response.statusCode(),
                            () -> "registrar must not access " + method + " " + path
                                    + ", response=" + response.asString());
                    assertEquals("FORBIDDEN", response.jsonPath().getString("error"),
                            () -> "unexpected error for " + method + " " + path);
                }
            }
        }

        int operations = adminOperations;
        assertTrue(createUserSeen, "OpenAPI must enumerate POST /v1/admin/users");
        assertTrue(resetPasswordSeen, "OpenAPI must enumerate PUT /v1/admin/users/{id}/password");
        assertTrue(operations > 10,
                () -> "expected the full admin API in OpenAPI, got " + operations + " operations");
    }

    private Response call(String method, String path, UUID actorId, String manager, String assignable) {
        RequestSpecification request = given()
                .header(USER_ID_HEADER, actorId.toString())
                .header(USER_ROLES_HEADER, manager)
                .contentType(ContentType.JSON);

        if ("put".equals(method) && path.matches("/v1/admin/users/[^/]+/password")) {
            request.body(Map.of("newPassword", VALID_PASSWORD));
        } else if ("post".equals(method) || "put".equals(method)) {
            request.body(Map.of(
                    "login", uniqueLogin(),
                    "password", VALID_PASSWORD,
                    "roles", List.of(assignable)
            ));
        }

        return switch (method) {
            case "get" -> request.when().get(path);
            case "post" -> request.when().post(path);
            case "put" -> request.when().put(path);
            case "delete" -> request.when().delete(path);
            case "patch" -> request.when().patch(path);
            case "head" -> request.when().head(path);
            case "options" -> request.when().options(path);
            default -> throw new IllegalArgumentException("Unsupported method: " + method);
        };
    }

    private static String concretePath(String path) {
        return path
                .replace("{manager}", "shop.registrar")
                .replace("{assignable}", "shop.customer")
                .replace("{role}", "shop.customer")
                .replace("{ruleId}", UUID.randomUUID().toString())
                .replace("{kid}", "a".repeat(43))
                .replace("{id}", UUID.randomUUID().toString());
    }

    private static String uniqueRole(String prefix) {
        return "test-" + prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
    }
}

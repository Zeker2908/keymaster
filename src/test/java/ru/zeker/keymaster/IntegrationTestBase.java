package ru.zeker.keymaster;

import io.quarkus.vertx.VertxContextSupport;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import io.vertx.mutiny.sqlclient.Pool;
import io.smallrye.mutiny.Uni;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

public abstract class IntegrationTestBase {

    protected static final Duration TIMEOUT = Duration.ofSeconds(20);
    protected static final String VALID_PASSWORD = TestPasswords.strong();
    protected static final String USER_ID_HEADER = "X-User-Id";
    protected static final String USER_ROLES_HEADER = "X-User-Roles";

    @Inject
    protected Pool pool;

    private final List<UUID> createdPrincipals = new CopyOnWriteArrayList<>();

    private final List<String> createdRoles = new CopyOnWriteArrayList<>();

    private List<UUID> adminsBeforeTest;

    @BeforeEach
    protected void rememberStateBeforeTest() {
        createdPrincipals.clear();
        createdRoles.clear();

        adminsBeforeTest = null;
        adminsBeforeTest = principalsWithAdminRole();
    }

    @AfterEach
    protected void cleanUpCreatedData() {
        try {

            createdPrincipals.forEach(this::deletePrincipal);

            createdRoles.forEach(this::deleteRole);
        } finally {
            createdPrincipals.clear();
            createdRoles.clear();
            if (adminsBeforeTest != null) {
                restoreAdminAssignments(adminsBeforeTest);
            }
        }
    }

    protected RequestSpecification adminRequest() {
        return adminRequest(UUID.randomUUID());
    }

    protected RequestSpecification adminRequest(UUID actorId) {
        return given()
                .header(USER_ID_HEADER, actorId.toString())
                .header(USER_ROLES_HEADER, "admin");
    }

    protected Response postUser(Map<String, Object> body) {
        Response response = adminRequest()
                .contentType(ContentType.JSON)
                .body(body)
                .when()
                .post("/v1/admin/users");

        if (response.statusCode() == 201) {
            createdPrincipals.add(UUID.fromString(response.jsonPath().getString("id")));
        }
        return response;
    }

    protected Response postUser(String login, List<String> roles) {
        return postUser(Map.of(
                "login", login,
                "password", VALID_PASSWORD,
                "roles", roles
        ));
    }

    protected Response postUserAs(UUID actorId, String actorRoles, Map<String, Object> body) {
        RequestSpecification request = given().header(USER_ID_HEADER, actorId.toString());
        if (actorRoles != null) {
            request.header(USER_ROLES_HEADER, actorRoles);
        }

        Response response = request
                .contentType(ContentType.JSON)
                .body(body)
                .when()
                .post("/v1/admin/users");

        if (response.statusCode() == 201) {
            createdPrincipals.add(UUID.fromString(response.jsonPath().getString("id")));
        }
        return response;
    }

    protected Response postUserAs(UUID actorId, String actorRoles, String login, List<String> roles) {
        return postUserAs(actorId, actorRoles, Map.of(
                "login", login,
                "password", VALID_PASSWORD,
                "roles", roles
        ));
    }

    protected Response createUserAs(UUID actorId, String actorRoles, String login, List<String> roles) {
        Response response = postUserAs(actorId, actorRoles, login, roles);
        assertEquals(201, response.statusCode(),
                () -> "creating user '" + login + "' as registrar failed: " + response.asString());
        return response;
    }

    protected Response createUser(List<String> roles) {
        return createUser(uniqueLogin(), roles);
    }

    protected Response createUser(String login, List<String> roles) {
        Response response = postUser(login, roles);
        assertEquals(201, response.statusCode(),
                () -> "creating user '" + login + "' failed: " + response.asString());
        return response;
    }

    protected Response postClient(String clientId, List<String> roles) {
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("clientId", clientId);
        if (roles != null) {
            body.put("roles", roles);
        }

        Response response = adminRequest()
                .contentType(ContentType.JSON)
                .body(body)
                .when()
                .post("/v1/admin/clients");

        if (response.statusCode() == 201) {
            createdPrincipals.add(UUID.fromString(response.jsonPath().getString("id")));
        }
        return response;
    }

    protected Response createClient(List<String> roles) {
        String clientId = uniqueClientId();
        Response response = postClient(clientId, roles);
        assertEquals(201, response.statusCode(),
                () -> "creating client '" + clientId + "' failed: " + response.asString());
        return response;
    }

    protected String uniqueClientId() {
        return "c-" + UUID.randomUUID().toString().substring(0, 8);
    }

    protected Response createRole(String name) {
        Response response = adminRequest()
                .contentType(ContentType.JSON)
                .body(Map.of(
                        "name", name,
                        "description", "Test role"
                ))
                .when()
                .post("/v1/admin/roles");

        if (response.statusCode() == 201) {
            createdRoles.add(name);
        }
        return response;
    }

    protected long count(String sql, Object parameter) {
        return pool.preparedQuery(sql)
                .execute(Tuple.of(parameter))
                .map(rows -> rows.iterator().next().getLong("c"))
                .await().atMost(TIMEOUT);
    }

    protected long count(String sql, Object... parameters) {
        return pool.preparedQuery(sql)
                .execute(Tuple.from(List.of(parameters)))
                .map(rows -> rows.iterator().next().getLong("c"))
                .await().atMost(TIMEOUT);
    }

    protected long count(String sql) {
        return pool.query(sql)
                .execute()
                .map(rows -> rows.iterator().next().getLong("c"))
                .await().atMost(TIMEOUT);
    }

    protected List<UUID> principalsWithAdminRole() {
        return pool.preparedQuery("""
                        SELECT pr.principal_id
                        FROM keymaster.principal_role pr
                        JOIN keymaster.role r ON r.id = pr.role_id
                        WHERE r.name = 'admin'
                        ORDER BY pr.principal_id
                        """)
                .execute()
                .map(rows -> {
                    List<UUID> ids = new ArrayList<>();
                    rows.forEach(row -> ids.add(row.getUUID("principal_id")));
                    return ids;
                })
                .await().atMost(TIMEOUT);
    }

    protected String uniqueLogin() {
        return "u-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private void deletePrincipal(UUID principalId) {
        pool.preparedQuery("DELETE FROM keymaster.principal WHERE id = $1")
                .execute(Tuple.of(principalId))
                .await().atMost(TIMEOUT);
    }

    private void deleteRole(String name) {
        pool.preparedQuery("""
                        DELETE FROM keymaster.role_delegation d
                        USING keymaster.role r
                        WHERE (d.manager_role_id = r.id OR d.assignable_role_id = r.id)
                          AND r.name = $1
                        """)
                .execute(Tuple.of(name))
                .await().atMost(TIMEOUT);

        pool.preparedQuery("""
                        DELETE FROM keymaster.role r
                        WHERE r.name = $1
                          AND NOT EXISTS (
                              SELECT 1
                              FROM keymaster.principal_role pr
                              WHERE pr.role_id = r.id
                          )
                        """)
                .execute(Tuple.of(name))
                .await().atMost(TIMEOUT);
    }

    private void restoreAdminAssignments(List<UUID> principalIds) {
        pool.preparedQuery("""
                        DELETE FROM keymaster.principal_role pr
                        USING keymaster.role r
                        WHERE pr.role_id = r.id
                          AND r.name = 'admin'
                        """)
                .execute()
                .await().atMost(TIMEOUT);

        for (UUID principalId : principalIds) {
            pool.preparedQuery("""
                            INSERT INTO keymaster.principal_role (principal_id, role_id)
                            SELECT p.id, r.id
                            FROM keymaster.principal p
                            JOIN keymaster.role r ON r.name = 'admin'
                            WHERE p.id = $1
                            ON CONFLICT DO NOTHING
                            """)
                    .execute(Tuple.of(principalId))
                    .await().atMost(TIMEOUT);
        }
    }
    protected <T> T awaitUni(java.util.function.Supplier<Uni<T>> uniSupplier) {
        try {
            return VertxContextSupport.subscribeAndAwait(
                    () -> uniSupplier.get().ifNoItem().after(TIMEOUT).fail());
        } catch (Throwable failure) {
            if (failure instanceof RuntimeException runtime) {
                throw runtime;
            }
            if (failure instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException(failure);
        }
    }

}

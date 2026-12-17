package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.time.Instant;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class UserStatusIntegrationTest extends IntegrationTestBase {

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
    void disablesUserRevokesAllSessionsAndWritesAudit() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");
        UUID principalId = UUID.fromString(userId);

        String firstToken = login(login).jsonPath().getString("refreshToken");
        String secondToken = login(login).jsonPath().getString("refreshToken");
        assertNotEquals(firstToken, secondToken);

        assertEquals(2L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NULL
                """, principalId));

        disable(userId)
                .then()
                .statusCode(204);

        adminRequest()
                .when()
                .get("/v1/admin/principals/{id}", userId)
                .then()
                .statusCode(200)
                .body("status", equalTo("DISABLED"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NULL
                """, principalId));

        assertEquals(2L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NOT NULL
                  AND revoked_reason = 'USER_DISABLED'
                """, principalId));

        refresh(firstToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        refresh(secondToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        login(login).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.disabled'
                  AND target_type = 'user'
                  AND target_id = $1
                """, userId));
    }

    @Test
    void enablesUserWritesAuditAndAllowsLogin() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");

        disable(userId).then().statusCode(204);

        enable(userId)
                .then()
                .statusCode(204);

        adminRequest()
                .when()
                .get("/v1/admin/principals/{id}", userId)
                .then()
                .statusCode(200)
                .body("status", equalTo("ACTIVE"));

        login(login).then()
                .statusCode(200);

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.enabled'
                  AND target_type = 'user'
                  AND target_id = $1
                """, userId));
    }

    @Test
    void repeatedDisableAndEnableAreIdempotent() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");

        login(login).jsonPath().getString("refreshToken");

        disable(userId).then().statusCode(204);
        disable(userId).then().statusCode(204);

        enable(userId).then().statusCode(204);
        enable(userId).then().statusCode(204);

        adminRequest()
                .when()
                .get("/v1/admin/principals/{id}", userId)
                .then()
                .statusCode(200)
                .body("status", equalTo("ACTIVE"));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.disabled'
                  AND target_id = $1
                """, userId));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.enabled'
                  AND target_id = $1
                """, userId));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_reason = 'USER_DISABLED'
                """, UUID.fromString(userId)));
    }

    @Test
    void returnsNotFoundForUnknownUser() {
        String userId = UUID.randomUUID().toString();

        disable(userId)
                .then()
                .statusCode(404)
                .body("error", equalTo("PRINCIPAL_NOT_FOUND"));

        enable(userId)
                .then()
                .statusCode(404)
                .body("error", equalTo("PRINCIPAL_NOT_FOUND"));
    }

    @Test
    void rejectsInvalidUserId() {
        disable("not-a-uuid")
                .then()
                .statusCode(400);

        enable("not-a-uuid")
                .then()
                .statusCode(400);
    }

    @Test
    void refusesToDisableLastActiveAdmin() {
        Response created = createUser(List.of("admin"));
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");
        UUID targetId = UUID.fromString(userId);

        String refreshToken = login(login).jsonPath().getString("refreshToken");

        // вычищаем остальных админов, чтобы целевой стал последним;
        // состояние назначений и созданных пользователей восстановит IntegrationTestBase
        pool.preparedQuery("""
                        DELETE FROM keymaster.principal_role pr
                        USING keymaster.role r
                        WHERE pr.role_id = r.id
                          AND r.name = 'admin'
                          AND pr.principal_id <> $1
                        """)
                .execute(Tuple.of(targetId))
                .await().atMost(TIMEOUT);

        disable(userId)
                .then()
                .statusCode(409)
                .body("error", equalTo("LAST_ADMIN"));

        adminRequest()
                .when()
                .get("/v1/admin/principals/{id}", userId)
                .then()
                .statusCode(200)
                .body("status", equalTo("ACTIVE"));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.disabled'
                  AND target_id = $1
                """, userId));

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NOT NULL
                """, targetId));

        refresh(refreshToken).then()
                .statusCode(200);
    }

    @Test
    void preventsConcurrentDisableOfLastAdmins() throws Exception {
        String firstUserId = createUser(List.of("admin")).jsonPath().getString("id");
        String secondUserId = createUser(List.of("admin")).jsonPath().getString("id");

        UUID firstId = UUID.fromString(firstUserId);
        UUID secondId = UUID.fromString(secondUserId);

        // оставляем админами только двух участников теста
        pool.preparedQuery("""
                        DELETE FROM keymaster.principal_role pr
                        USING keymaster.role r
                        WHERE pr.role_id = r.id
                          AND r.name = 'admin'
                          AND pr.principal_id NOT IN ($1, $2)
                        """)
                .execute(Tuple.of(firstId, secondId))
                .await().atMost(TIMEOUT);

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);

        try (ExecutorService executor = Executors.newFixedThreadPool(2)) {
            Future<Response> first = executor.submit(() -> {
                ready.countDown();
                start.await();
                return disable(firstUserId);
            });

            Future<Response> second = executor.submit(() -> {
                ready.countDown();
                start.await();
                return disable(secondUserId);
            });

            assertTrue(ready.await(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS));
            start.countDown();

            Response firstResponse = first.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            Response secondResponse = second.get(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);

            List<Integer> statuses = List.of(
                    firstResponse.statusCode(),
                    secondResponse.statusCode()
            );

            assertEquals(1, statuses.stream().filter(status -> status == 204).count());
            assertEquals(1, statuses.stream().filter(status -> status == 409).count());

            Response conflict = firstResponse.statusCode() == 409
                    ? firstResponse
                    : secondResponse;

            assertEquals("LAST_ADMIN", conflict.jsonPath().getString("error"));
        }

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.principal p
                JOIN keymaster.principal_role pr ON pr.principal_id = p.id
                JOIN keymaster.role r ON r.id = pr.role_id
                WHERE r.name = 'admin'
                  AND p.status = 'ACTIVE'
                """));

        long firstAudit = count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.disabled'
                  AND target_id = $1
                """, firstUserId);

        long secondAudit = count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'user.disabled'
                  AND target_id = $1
                """, secondUserId);

        assertEquals(1L, firstAudit + secondAudit);
    }

    private Response disable(String userId) {
        return adminRequest()
                .when()
                .post("/v1/admin/principals/{id}/disable", userId);
    }

    private Response enable(String userId) {
        return adminRequest()
                .when()
                .post("/v1/admin/principals/{id}/enable", userId);
    }

    private Response login(String login) {
        return given()
                .contentType(ContentType.JSON)
                .body(Map.of("login", login, "password", VALID_PASSWORD))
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
}

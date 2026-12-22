package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.TestPasswords;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.time.Instant;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

@QuarkusTest
class UserPasswordResetIntegrationTest extends IntegrationTestBase {

    private static final String NEW_PASSWORD = TestPasswords.strong();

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
    void requiresUserIdentity() {
        given()
                .contentType(ContentType.JSON)
                .body(Map.of(
                        "currentPassword", VALID_PASSWORD,
                        "newPassword", NEW_PASSWORD))
                .when()
                .post("/v1/auth/password")
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));
    }

    @Test
    void rejectsUnknownUserIdentity() {
        resetPassword(UUID.randomUUID().toString(), VALID_PASSWORD, NEW_PASSWORD)
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));
    }

    @Test
    void resetsPasswordAndRevokesAllRefreshTokens() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");
        UUID principalId = UUID.fromString(userId);

        String firstToken = login(login, VALID_PASSWORD).jsonPath().getString("refreshToken");
        String secondToken = login(login, VALID_PASSWORD).jsonPath().getString("refreshToken");
        assertNotEquals(firstToken, secondToken);

        resetPassword(userId, VALID_PASSWORD, NEW_PASSWORD)
                .then()
                .statusCode(204);

        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NULL
                """, principalId));

        refresh(firstToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        refresh(secondToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        login(login, VALID_PASSWORD).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));

        login(login, NEW_PASSWORD).then()
                .statusCode(200);

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'credentials.changed_at'
                  AND target_type = 'user'
                  AND target_id = $1
                  AND details->>'login' = $2
                """, userId, login));
    }

    @Test
    void rejectsWrongCurrentPasswordAndKeepsPassword() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");
        UUID principalId = UUID.fromString(userId);

        String refreshToken = login(login, VALID_PASSWORD).jsonPath().getString("refreshToken");

        resetPassword(userId, TestPasswords.strong(), NEW_PASSWORD)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_at IS NULL
                """, principalId));

        refresh(refreshToken).then()
                .statusCode(200);

        login(login, VALID_PASSWORD).then()
                .statusCode(200);

        login(login, NEW_PASSWORD).then()
                .statusCode(401);
    }

    @Test
    void keepsPasswordWhenNewPasswordViolatesPolicy() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");
        String login = created.jsonPath().getString("login");

        resetPassword(userId, VALID_PASSWORD, "short")
                .then()
                .statusCode(400)
                .body("error", equalTo("PASSWORD_POLICY_VIOLATION"));

        login(login, VALID_PASSWORD).then()
                .statusCode(200);
    }

    @Test
    void rejectsMissingPasswords() {
        Response created = createUser(List.of());
        String userId = created.jsonPath().getString("id");

        userRequest(userId)
                .contentType(ContentType.JSON)
                .body(Map.of("newPassword", NEW_PASSWORD))
                .when()
                .post("/v1/auth/password")
                .then()
                .statusCode(400)
                .body("status", equalTo(400));

        userRequest(userId)
                .contentType(ContentType.JSON)
                .body(Map.of("currentPassword", VALID_PASSWORD))
                .when()
                .post("/v1/auth/password")
                .then()
                .statusCode(400)
                .body("status", equalTo(400));
    }

    private Response resetPassword(String userId, String oldPassword, String newPassword) {
        return userRequest(userId)
                .contentType(ContentType.JSON)
                .body(Map.of(
                        "currentPassword", oldPassword,
                        "newPassword", newPassword))
                .when()
                .post("/v1/auth/password");
    }

    private RequestSpecification userRequest(String userId) {
        return given().header(USER_ID_HEADER, userId);
    }

    private Response login(String login, String password) {
        return given()
                .contentType(ContentType.JSON)
                .body(Map.of("login", login, "password", password))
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

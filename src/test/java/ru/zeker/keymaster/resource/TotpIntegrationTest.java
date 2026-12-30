package ru.zeker.keymaster.resource;

import com.bastiaanjansen.otp.TOTPGenerator;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.vertx.VertxContextSupport;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.TestPasswords;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.service.key.SigningKeyService;
import ru.zeker.keymaster.util.Secrets;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class TotpIntegrationTest extends IntegrationTestBase {

    private static final String RECOVERY_CODE_FORMAT = "[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}";
    private static final String CHALLENGE_FORMAT = "[A-Za-z0-9_-]{43}";

    @Inject
    SigningKeyService signingKeys;

    @BeforeEach
    void ensureActiveSigningKey() throws Throwable {
        VertxContextSupport.subscribeAndAwait(
                () -> signingKeys.ensureInitialKey(Algorithm.RS256, Instant.now())
                        .ifNoItem()
                        .after(TIMEOUT)
                        .fail());
    }

    @Test
    void setupConfirmLoginAndRecoveryCodeFlow() {
        Response created = createUser(List.of());
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        String login = created.jsonPath().getString("login");
        String userIdValue = userId.toString();

        Response initialLogin = login(login, VALID_PASSWORD);
        initialLogin.then().statusCode(200);
        String preConfirmRefresh = initialLogin.jsonPath().getString("refreshToken");

        setupTotp(userIdValue, TestPasswords.strong())
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));

        Response setup = setupTotp(userIdValue, VALID_PASSWORD);
        setup.then()
                .statusCode(200)
                .body("secret", not(emptyOrNullString()))
                .body("otpauthUri", not(emptyOrNullString()));
        String secret = setup.jsonPath().getString("secret");
        assertTrue(secret.matches("[A-Z2-7]{32}"), secret);
        assertTrue(setup.jsonPath().getString("otpauthUri").startsWith("otpauth://totp/"));
        assertTrue(setup.jsonPath().getString("otpauthUri").contains("secret=" + secret));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.totp_credential
                WHERE principal_id = $1 AND confirmed_at IS NULL
                """, userId));

        Response pendingLogin = login(login, VALID_PASSWORD);
        pendingLogin.then().statusCode(200);
        assertNotNull(pendingLogin.jsonPath().getString("accessToken"));
        String preConfirmRefresh2 = pendingLogin.jsonPath().getString("refreshToken");

        confirmTotp(userIdValue, wrongCode(secret))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));

        Response confirmed = confirmTotp(userIdValue, code(secret, 0));
        confirmed.then().statusCode(200);
        List<String> recoveryCodes = confirmed.jsonPath().getList("recoveryCodes", String.class);
        assertEquals(10, recoveryCodes.size());
        recoveryCodes.forEach(value -> assertTrue(value.matches(RECOVERY_CODE_FORMAT), value));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.totp_credential
                WHERE principal_id = $1 AND confirmed_at IS NOT NULL
                """, userId));
        assertEquals(10L, count("""
                SELECT count(*) AS c
                FROM keymaster.totp_recovery_code
                WHERE principal_id = $1
                  AND used_at IS NULL
                  AND octet_length(code_hash) = 32
                """, userId));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'totp.enabled'
                  AND target_type = 'user'
                  AND target_id = $1
                """, userIdValue));

        refresh(preConfirmRefresh)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
        refresh(preConfirmRefresh2)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
        assertTrue(count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                  AND revoked_reason = 'TOTP_CHANGED'
                """, userId) >= 2L);

        Response firstStep = login(login, VALID_PASSWORD);
        firstStep.then()
                .statusCode(202)
                .body("mfaRequired", equalTo(true))
                .body("challengeId", not(emptyOrNullString()))
                .body("expiresIn", equalTo(300));
        assertEquals(
                Set.of("mfaRequired", "challengeId", "expiresIn"),
                firstStep.jsonPath().getMap("$").keySet()
        );
        String challengeId = firstStep.jsonPath().getString("challengeId");
        assertTrue(challengeId.matches(CHALLENGE_FORMAT), challengeId);

        loginTotp(challengeId, wrongCode(secret))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));

        String loginCode = code(secret, 1);
        Response completed = loginTotp(challengeId, loginCode);
        completed.then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()))
                .body("tokenType", equalTo("Bearer"))
                .body("refreshToken", not(emptyOrNullString()));
        assertEquals(
                Set.of("accessToken", "tokenType", "expiresIn", "refreshToken"),
                completed.jsonPath().getMap("$").keySet()
        );

        loginTotp(challengeId, loginCode)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_LOGIN_CHALLENGE"));

        Response secondStep = login(login, VALID_PASSWORD);
        secondStep.then().statusCode(202);
        String replayChallenge = secondStep.jsonPath().getString("challengeId");

        loginTotp(replayChallenge, loginCode)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));

        loginTotp(replayChallenge, recoveryCodes.get(0))
                .then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()));

        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'totp.recovery_used'
                  AND target_type = 'user'
                  AND target_id = $1
                """, userIdValue));

        Response thirdStep = login(login, VALID_PASSWORD);
        thirdStep.then().statusCode(202);
        String thirdChallenge = thirdStep.jsonPath().getString("challengeId");

        loginTotp(thirdChallenge, recoveryCodes.get(0))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));

        loginTotp(thirdChallenge, recoveryCodes.get(1))
                .then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()));
        assertEquals(2L, count("""
                SELECT count(*) AS c
                FROM keymaster.totp_recovery_code
                WHERE principal_id = $1 AND used_at IS NOT NULL
                """, userId));
    }

    @Test
    void challengeBurnsAfterMaxAttemptsAndExpires() {
        Response created = createUser(List.of());
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        String login = created.jsonPath().getString("login");
        EnabledTotp enabled = enableTotp(userId);

        Response firstStep = login(login, VALID_PASSWORD);
        firstStep.then().statusCode(202);
        String challengeId = firstStep.jsonPath().getString("challengeId");
        String wrong = wrongCode(enabled.secret());

        for (int attempt = 1; attempt <= 5; attempt++) {
            loginTotp(challengeId, wrong)
                    .then()
                    .statusCode(401)
                    .body("error", equalTo("INVALID_TOTP_CODE"));
        }

        loginTotp(challengeId, code(enabled.secret(), 1))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_LOGIN_CHALLENGE"));

        String tokenHash = Secrets.sha256Hex(challengeId);
        assertEquals(5, failedAttempts(tokenHash));
        assertNotNull(consumedAt(tokenHash));

        Response freshStep = login(login, VALID_PASSWORD);
        freshStep.then().statusCode(202);
        String freshChallenge = freshStep.jsonPath().getString("challengeId");
        loginTotp(freshChallenge, code(enabled.secret(), 1))
                .then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()));

        Response expiredStep = login(login, VALID_PASSWORD);
        expiredStep.then().statusCode(202);
        String expiredChallenge = expiredStep.jsonPath().getString("challengeId");
        String expiredHash = Secrets.sha256Hex(expiredChallenge);
        pool.preparedQuery("""
                        UPDATE keymaster.login_challenge
                        SET created_at = now() - interval '10 minutes',
                            expires_at = now() - interval '1 second'
                        WHERE token_hash = $1
                        """)
                .execute(Tuple.of(expiredHash))
                .await().atMost(TIMEOUT);

        loginTotp(expiredChallenge, code(enabled.secret(), 1))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_LOGIN_CHALLENGE"));

        loginTotp("not-a-valid-challenge", code(enabled.secret(), 1))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_LOGIN_CHALLENGE"));

        loginTotp("A".repeat(43), code(enabled.secret(), 1))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_LOGIN_CHALLENGE"));

        loginTotp(challengeId, enabled.recoveryCodes().get(0))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_LOGIN_CHALLENGE"));
    }

    @Test
    void regenerateDisableAndAdminResetRevokeSessionsAndAudit() {
        Response created = createUser(List.of());
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        String login = created.jsonPath().getString("login");
        String userIdValue = userId.toString();
        EnabledTotp enabled = enableTotp(userId);
        String totpCode = code(enabled.secret(), 1);

        Response firstStep = login(login, VALID_PASSWORD);
        firstStep.then().statusCode(202);
        Response loggedIn = loginTotp(firstStep.jsonPath().getString("challengeId"), totpCode);
        loggedIn.then().statusCode(200);
        String activeRefresh = loggedIn.jsonPath().getString("refreshToken");

        regenerateRecoveryCodes(userIdValue, TestPasswords.strong(), totpCode)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));
        regenerateRecoveryCodes(userIdValue, VALID_PASSWORD, "000000")
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));

        Response regenerated = regenerateRecoveryCodes(userIdValue, VALID_PASSWORD, totpCode);
        regenerated.then().statusCode(200);
        List<String> newRecoveryCodes = regenerated.jsonPath().getList("recoveryCodes", String.class);
        assertEquals(10, newRecoveryCodes.size());
        newRecoveryCodes.forEach(value -> assertTrue(value.matches(RECOVERY_CODE_FORMAT), value));
        assertEquals(10L, count("""
                SELECT count(*) AS c
                FROM keymaster.totp_recovery_code
                WHERE principal_id = $1 AND used_at IS NULL
                """, userId));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'totp.recovery_regenerated'
                  AND target_type = 'user'
                  AND target_id = $1
                """, userIdValue));

        Response oldCodeStep = login(login, VALID_PASSWORD);
        oldCodeStep.then().statusCode(202);
        String oldCodeChallenge = oldCodeStep.jsonPath().getString("challengeId");
        loginTotp(oldCodeChallenge, enabled.recoveryCodes().get(0))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));
        loginTotp(oldCodeChallenge, newRecoveryCodes.get(0))
                .then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'totp.recovery_used'
                  AND target_type = 'user'
                  AND target_id = $1
                """, userIdValue));

        disableTotp(userIdValue, TestPasswords.strong(), totpCode)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));
        disableTotp(userIdValue, VALID_PASSWORD, "invalid")
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));

        disableTotp(userIdValue, VALID_PASSWORD, totpCode)
                .then()
                .statusCode(204);

        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.totp_credential WHERE principal_id = $1", userId));
        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.totp_recovery_code WHERE principal_id = $1", userId));
        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1 AND revoked_at IS NULL
                """, userId));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'totp.disabled'
                  AND target_type = 'user'
                  AND target_id = $1
                """, userIdValue));
        refresh(activeRefresh)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        login(login, VALID_PASSWORD)
                .then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()));

        disableTotp(userIdValue, VALID_PASSWORD, "123456")
                .then()
                .statusCode(409)
                .body("error", equalTo("TOTP_NOT_ENABLED"));

        Response secondCreated = createUser(List.of());
        UUID secondUserId = UUID.fromString(secondCreated.jsonPath().getString("id"));
        String secondLogin = secondCreated.jsonPath().getString("login");
        String secondUserIdValue = secondUserId.toString();
        EnabledTotp secondTotp = enableTotp(secondUserId);
        Response secondLoginStep = login(secondLogin, VALID_PASSWORD);
        secondLoginStep.then().statusCode(202);
        String secondRefresh = loginTotp(
                secondLoginStep.jsonPath().getString("challengeId"),
                code(secondTotp.secret(), 1))
                .then().statusCode(200)
                .extract().jsonPath().getString("refreshToken");
        assertNotNull(secondRefresh);

        given()
                .header(USER_ID_HEADER, UUID.randomUUID().toString())
                .header(USER_ROLES_HEADER, "user")
                .when()
                .delete("/v1/admin/users/{id}/totp", secondUserIdValue)
                .then()
                .statusCode(403)
                .body("error", equalTo("FORBIDDEN"));

        adminRequest()
                .when()
                .delete("/v1/admin/users/{id}/totp", secondUserIdValue)
                .then()
                .statusCode(204);

        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.totp_credential WHERE principal_id = $1", secondUserId));
        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.totp_recovery_code WHERE principal_id = $1", secondUserId));
        assertEquals(0L, count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1 AND revoked_at IS NULL
                """, secondUserId));
        assertEquals(1L, count("""
                SELECT count(*) AS c
                FROM keymaster.audit_log
                WHERE action = 'totp.reset'
                  AND target_type = 'user'
                  AND target_id = $1
                """, secondUserIdValue));
        refresh(secondRefresh)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
        login(secondLogin, VALID_PASSWORD)
                .then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()));

        adminRequest()
                .when()
                .delete("/v1/admin/users/{id}/totp", UUID.randomUUID().toString())
                .then()
                .statusCode(404)
                .body("error", equalTo("USER_NOT_FOUND"));

        Response client = createClient(List.of());
        UUID clientId = UUID.fromString(client.jsonPath().getString("id"));
        adminRequest()
                .when()
                .delete("/v1/admin/users/{id}/totp", clientId.toString())
                .then()
                .statusCode(404)
                .body("error", equalTo("USER_NOT_FOUND"));

        String activeRefreshAfterReset = login(secondLogin, VALID_PASSWORD).jsonPath().getString("refreshToken");
        adminRequest()
                .when()
                .delete("/v1/admin/users/{id}/totp", secondUserIdValue)
                .then()
                .statusCode(204);
        refresh(activeRefreshAfterReset)
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void setupAndConfirmValidationTransitions() {
        Response created = createUser(List.of());
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        String login = created.jsonPath().getString("login");
        String userIdValue = userId.toString();
        Response client = createClient(List.of());
        UUID clientId = UUID.fromString(client.jsonPath().getString("id"));

        given()
                .contentType(ContentType.JSON)
                .body(Map.of("password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/totp/setup")
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));

        userRequest(UUID.randomUUID().toString())
                .contentType(ContentType.JSON)
                .body(Map.of("password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/totp/setup")
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));

        userRequest(clientId.toString())
                .contentType(ContentType.JSON)
                .body(Map.of("password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/totp/setup")
                .then()
                .statusCode(401)
                .body("error", equalTo("UNAUTHORIZED"));

        userRequest(userIdValue)
                .contentType(ContentType.JSON)
                .body(Map.of())
                .when()
                .post("/v1/auth/totp/setup")
                .then()
                .statusCode(400);

        confirmTotp(userIdValue, "123456")
                .then()
                .statusCode(409)
                .body("error", equalTo("TOTP_NOT_PENDING"));

        disableTotp(userIdValue, VALID_PASSWORD, "123456")
                .then()
                .statusCode(409)
                .body("error", equalTo("TOTP_NOT_ENABLED"));

        regenerateRecoveryCodes(userIdValue, VALID_PASSWORD, "123456")
                .then()
                .statusCode(409)
                .body("error", equalTo("TOTP_NOT_ENABLED"));

        Response firstSetup = setupTotp(userIdValue, VALID_PASSWORD);
        firstSetup.then().statusCode(200);
        String firstSecret = firstSetup.jsonPath().getString("secret");

        Response secondSetup = setupTotp(userIdValue, VALID_PASSWORD);
        secondSetup.then().statusCode(200);
        String secondSecret = secondSetup.jsonPath().getString("secret");
        assertNotEquals(firstSecret, secondSecret);

        confirmTotp(userIdValue, code(firstSecret, 0))
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_TOTP_CODE"));

        confirmTotp(userIdValue, code(secondSecret, 0))
                .then()
                .statusCode(200);

        setupTotp(userIdValue, VALID_PASSWORD)
                .then()
                .statusCode(409)
                .body("error", equalTo("TOTP_ALREADY_ENABLED"));

        confirmTotp(userIdValue, code(secondSecret, 0))
                .then()
                .statusCode(409)
                .body("error", equalTo("TOTP_ALREADY_ENABLED"));

        long beforeChallenge = count("""
                SELECT count(*) AS c
                FROM keymaster.login_challenge
                WHERE principal_id = $1
                """, userId);
        login(login, TestPasswords.strong())
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_CREDENTIALS"));
        assertEquals(beforeChallenge, count("""
                SELECT count(*) AS c
                FROM keymaster.login_challenge
                WHERE principal_id = $1
                """, userId));
    }

    @Test
    void webLoginReturnsNoTokensUntilTotpVerified() {
        Response created = createUser(List.of());
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        String login = created.jsonPath().getString("login");
        EnabledTotp enabled = enableTotp(userId);

        Response webFirstStep = given()
                .contentType(ContentType.JSON)
                .body(Map.of("login", login, "password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/web/login");
        webFirstStep.then()
                .statusCode(202)
                .body("mfaRequired", equalTo(true))
                .body("challengeId", not(emptyOrNullString()))
                .body("expiresIn", equalTo(300));
        assertEquals(
                Set.of("mfaRequired", "challengeId", "expiresIn"),
                webFirstStep.jsonPath().getMap("$").keySet()
        );
        assertNull(webFirstStep.getHeader("Set-Cookie"));

        String challengeId = webFirstStep.jsonPath().getString("challengeId");
        Response webSecondStep = given()
                .contentType(ContentType.JSON)
                .body(Map.of(
                        "challengeId", challengeId,
                        "code", enabled.recoveryCodes().get(0)))
                .when()
                .post("/v1/auth/web/login/totp");
        webSecondStep.then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()))
                .body("tokenType", equalTo("Bearer"))
                .body("expiresIn", not(equalTo(0)));
        assertEquals(
                Set.of("accessToken", "tokenType", "expiresIn"),
                webSecondStep.jsonPath().getMap("$").keySet()
        );
        String setCookie = webSecondStep.getHeader("Set-Cookie");
        assertNotNull(setCookie);
        assertTrue(setCookie.contains("HttpOnly"));
        assertTrue(setCookie.contains("SameSite"));
    }

    private EnabledTotp enableTotp(UUID userId) {
        Response setup = setupTotp(userId.toString(), VALID_PASSWORD);
        setup.then().statusCode(200);
        String secret = setup.jsonPath().getString("secret");
        Response confirmed = confirmTotp(userId.toString(), code(secret, 0));
        confirmed.then().statusCode(200);
        List<String> recoveryCodes = confirmed.jsonPath().getList("recoveryCodes", String.class);
        assertEquals(10, recoveryCodes.size());
        return new EnabledTotp(secret, recoveryCodes);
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

    private Response loginTotp(String challengeId, String code) {
        return given()
                .contentType(ContentType.JSON)
                .body(Map.of("challengeId", challengeId, "code", code))
                .when()
                .post("/v1/auth/login/totp");
    }

    private Response refresh(String refreshToken) {
        return given()
                .contentType(ContentType.JSON)
                .body(Map.of("refreshToken", refreshToken))
                .when()
                .post("/v1/auth/refresh");
    }

    private Response setupTotp(String userId, String password) {
        return userRequest(userId)
                .contentType(ContentType.JSON)
                .body(Map.of("password", password))
                .when()
                .post("/v1/auth/totp/setup");
    }

    private Response confirmTotp(String userId, String code) {
        return userRequest(userId)
                .contentType(ContentType.JSON)
                .body(Map.of("code", code))
                .when()
                .post("/v1/auth/totp/confirm");
    }

    private Response disableTotp(String userId, String password, String code) {
        return userRequest(userId)
                .contentType(ContentType.JSON)
                .body(Map.of("password", password, "code", code))
                .when()
                .post("/v1/auth/totp/disable");
    }

    private Response regenerateRecoveryCodes(String userId, String password, String code) {
        return userRequest(userId)
                .contentType(ContentType.JSON)
                .body(Map.of("password", password, "code", code))
                .when()
                .post("/v1/auth/totp/recovery-codes/regenerate");
    }

    private static String code(String secret, int offsetSteps) {
        Instant now = Instant.now().plusSeconds(offsetSteps * 30L);
        return new TOTPGenerator.Builder(secret).build().at(now);
    }

    private static String wrongCode(String secret) {
        String valid = code(secret, 0);
        char last = valid.charAt(5);
        char replacement = last == '0' ? '1' : '0';
        return valid.substring(0, 5) + replacement;
    }

    private long failedAttempts(String tokenHash) {
        return count("""
                SELECT failed_attempts AS c
                FROM keymaster.login_challenge
                WHERE token_hash = $1
                """, tokenHash);
    }

    private Object consumedAt(String tokenHash) {
        return pool.preparedQuery("""
                        SELECT consumed_at
                        FROM keymaster.login_challenge
                        WHERE token_hash = $1
                        """)
                .execute(Tuple.of(tokenHash))
                .await().atMost(TIMEOUT)
                .iterator()
                .next()
                .getOffsetDateTime("consumed_at");
    }

    private record EnabledTotp(String secret, List<String> recoveryCodes) {
    }
}

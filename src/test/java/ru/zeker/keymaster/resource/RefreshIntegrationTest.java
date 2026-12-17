package ru.zeker.keymaster.resource;

import com.nimbusds.jwt.SignedJWT;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.config.CookieConfig;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.time.Instant;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.emptyOrNullString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

@QuarkusTest
class RefreshIntegrationTest extends IntegrationTestBase {

    @Inject
    SigningKeyService signingKeys;

    @Inject
    CookieConfig cookieConfig;

    @BeforeEach
    void ensureActiveSigningKey() throws Throwable {
        io.quarkus.vertx.VertxContextSupport.subscribeAndAwait(
                () -> signingKeys.ensureInitialKey(Algorithm.RS256, Instant.now())
                        .ifNoItem()
                        .after(TIMEOUT)
                        .fail());
    }

    @Test
    void rotatesRefreshTokenAndRevokesSessionOnReuse() throws Exception {
        Response created = createUser(List.of());
        String login = created.jsonPath().getString("login");
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));

        String oldToken = login(login).jsonPath().getString("refreshToken");

        Response rotated = refresh(oldToken);

        rotated.then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()))
                .body("refreshToken", not(emptyOrNullString()))
                .body("tokenType", equalTo("Bearer"));

        String newToken = rotated.jsonPath().getString("refreshToken");
        assertNotEquals(oldToken, newToken);

        SignedJWT accessToken = SignedJWT.parse(rotated.jsonPath().getString("accessToken"));
        assertEquals(userId.toString(), accessToken.getJWTClaimsSet().getSubject());

        refresh(oldToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        // reuse detection revokes the whole session, including the token issued by the rotation
        refresh(newToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void rejectsUnknownRefreshToken() {
        refresh("A".repeat(43)).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void rejectsMalformedRefreshToken() {
        given()
                .contentType(ContentType.JSON)
                .body(Map.of("refreshToken", "too-short"))
                .when()
                .post("/v1/auth/refresh")
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"))
                .body("message", equalTo("Invalid refresh token"));
    }

    @Test
    void rejectsRefreshForDisabledPrincipal() {
        Response created = createUser(List.of());
        String login = created.jsonPath().getString("login");
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));

        String refreshToken = login(login).jsonPath().getString("refreshToken");

        pool.preparedQuery("UPDATE keymaster.principal SET status = 'DISABLED' WHERE id = $1")
                .execute(Tuple.of(userId))
                .await().atMost(TIMEOUT);

        refresh(refreshToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void rotatesRefreshTokenFromWebCookie() {
        Response created = createUser(List.of());
        String login = created.jsonPath().getString("login");

        Response loginResponse = given()
                .contentType(ContentType.JSON)
                .body(Map.of("login", login, "password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/web/login");

        loginResponse.then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()))
                .body("refreshToken", nullValue());

        String oldCookie = loginResponse.cookie(cookieConfig.name());
        assertNotNull(oldCookie);

        Response refreshed = given()
                .cookie(cookieConfig.name(), oldCookie)
                .when()
                .post("/v1/auth/web/refresh");

        refreshed.then()
                .statusCode(200)
                .body("accessToken", not(emptyOrNullString()))
                .body("refreshToken", nullValue());

        String newCookie = refreshed.cookie(cookieConfig.name());
        assertNotNull(newCookie);
        assertNotEquals(oldCookie, newCookie);

        given()
                .cookie(cookieConfig.name(), oldCookie)
                .when()
                .post("/v1/auth/web/refresh")
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void rejectsWebRefreshWithoutCookie() {
        given()
                .when()
                .post("/v1/auth/web/refresh")
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void logoutAllRevokesAllSessions() {
        Response created = createUser(List.of());
        String login = created.jsonPath().getString("login");

        String firstToken = login(login).jsonPath().getString("refreshToken");
        String secondToken = login(login).jsonPath().getString("refreshToken");

        assertNotEquals(firstToken, secondToken);

        given()
                .contentType(ContentType.JSON)
                .body(Map.of("refreshToken", firstToken))
                .when()
                .post("/v1/auth/logout/all")
                .then()
                .statusCode(204);

        refresh(firstToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        refresh(secondToken).then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void logoutAllWebRevokesAllSessionsAndClearsCookie() {
        Response created = createUser(List.of());
        String login = created.jsonPath().getString("login");

        Response firstLogin = given()
                .contentType(ContentType.JSON)
                .body(Map.of("login", login, "password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/web/login");

        Response secondLogin = given()
                .contentType(ContentType.JSON)
                .body(Map.of("login", login, "password", VALID_PASSWORD))
                .when()
                .post("/v1/auth/web/login");

        firstLogin.then().statusCode(200);
        secondLogin.then().statusCode(200);

        String firstCookie = firstLogin.cookie(cookieConfig.name());
        String secondCookie = secondLogin.cookie(cookieConfig.name());

        assertNotNull(firstCookie);
        assertNotNull(secondCookie);
        assertNotEquals(firstCookie, secondCookie);

        Response logout = given()
                .cookie(cookieConfig.name(), firstCookie)
                .when()
                .post("/v1/auth/web/logout/all");

        logout.then()
                .statusCode(204);

        String setCookie = logout.getHeader("Set-Cookie");

        assertNotNull(setCookie);
        org.junit.jupiter.api.Assertions.assertTrue(
                setCookie.contains(cookieConfig.name() + "="));
        org.junit.jupiter.api.Assertions.assertTrue(
                setCookie.toLowerCase().contains("max-age=0"));

        given()
                .cookie(cookieConfig.name(), firstCookie)
                .when()
                .post("/v1/auth/web/refresh")
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));

        given()
                .cookie(cookieConfig.name(), secondCookie)
                .when()
                .post("/v1/auth/web/refresh")
                .then()
                .statusCode(401)
                .body("error", equalTo("INVALID_REFRESH_TOKEN"));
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

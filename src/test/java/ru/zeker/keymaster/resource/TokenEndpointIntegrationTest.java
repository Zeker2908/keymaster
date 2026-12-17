package ru.zeker.keymaster.resource;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.oauth.ClientSecrets;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.time.Instant;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class TokenEndpointIntegrationTest extends IntegrationTestBase {

    private static final String FORM = "application/x-www-form-urlencoded";
    private static final String GRANT = "grant_type=client_credentials";

    @Inject
    SigningKeyService signingKeys;

    @Inject
    KeysConfig keysConfig;

    @BeforeEach
    void ensureActiveSigningKey() throws Throwable {
        io.quarkus.vertx.VertxContextSupport.subscribeAndAwait(
                () -> signingKeys.ensureInitialKey(Algorithm.RS256, Instant.now())
                        .ifNoItem()
                        .after(TIMEOUT)
                        .fail());
    }

    @Test
    void issuesSignedAccessTokenWithClientRolesUsingBasic() throws Exception {
        String role = uniqueRoleName();
        createRole(role).then().statusCode(201);
        Response created = createClient(List.of(role));
        String clientId = created.jsonPath().getString("clientId");
        UUID principalId = UUID.fromString(created.jsonPath().getString("id"));
        String secret = created.jsonPath().getString("clientSecret");

        Response response = tokenRequest(basic(clientId, secret), "grant_type=client_credentials");

        response.then()
                .statusCode(200)
                .body("access_token", notNullValue())
                .body("token_type", equalTo("Bearer"))
                .body("expires_in", equalTo((int) keysConfig.maxAccessTtl().toSeconds()))
                .body("refresh_token", nullValue())
                .body("scope", nullValue());
        assertEquals(Set.of("access_token", "token_type", "expires_in"),
                response.jsonPath().getMap("$").keySet());
        assertEquals("no-store", response.header("Cache-Control"));
        assertEquals("no-cache", response.header("Pragma"));

        SignedJWT token = SignedJWT.parse(response.jsonPath().getString("access_token"));
        JWKSet jwks = fetchJwks();
        JWK jwk = jwks.getKeyByKeyId(token.getHeader().getKeyID());
        assertNotNull(jwk);
        assertTrue(token.verify(new RSASSAVerifier(jwk.toRSAKey())));

        JWTClaimsSet claims = token.getJWTClaimsSet();
        assertEquals(principalId.toString(), claims.getSubject());
        assertEquals(List.of(role), claims.getStringListClaim("roles"));
        assertEquals("http://keymaster", claims.getIssuer());
        assertEquals(List.of("gatekeeper"), claims.getAudience());
        assertNotNull(claims.getJWTID());
        assertEquals("JWT", token.getHeader().getType().getType());
    }

    @Test
    void acceptsUrlEncodedBasicParts() {
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("clientId");
        String secret = created.jsonPath().getString("clientSecret");

        tokenRequest(basicEncodedParts(clientId, secret), "grant_type=client_credentials")
                .then().statusCode(200).body("access_token", notNullValue());
    }

    @Test
    void rejectsMalformedRequestsWithOAuthErrors() {
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("clientId");
        String secret = created.jsonPath().getString("clientSecret");

        assertOAuthError(tokenRequest(null, "grant_type=client_credentials"), 401, "invalid_client", true);
        assertOAuthError(tokenRequest(null, ""), 400, "invalid_request", false);
        assertOAuthError(tokenRequest(null, "client_id=" + clientId + "&client_secret=" + secret),
                400, "invalid_request", false);
        assertOAuthError(tokenRequest(null, "grant_type=password&client_id=" + clientId
                + "&client_secret=" + secret), 400, "unsupported_grant_type", false);
        assertOAuthError(tokenRequest(null, "grant_type=client_credentials&grant_type=client_credentials"
                + "&client_id=" + clientId + "&client_secret=" + secret), 400, "invalid_request", false);
        assertOAuthError(tokenRequest(null, "grant_type=client_credentials&client_id=" + clientId
                + "&client_id=" + clientId + "&client_secret=" + secret), 400, "invalid_request", false);
        assertOAuthError(tokenRequest(null, "grant_type=%ZZ&client_id=" + clientId
                + "&client_secret=" + secret), 400, "invalid_request", false);
        assertOAuthError(tokenRequest(null, "grant_type=client_credentials&client_id=" + clientId
                + "&client_secret=" + secret + "&client_secret=" + secret), 400, "invalid_request", false);

        assertOAuthError(tokenRequest(basic(clientId, secret), "grant_type=client_credentials&client_id="
                + clientId + "&client_secret=" + secret), 400, "invalid_request", false);
        assertOAuthError(tokenRequest("Basic !!!", "grant_type=client_credentials"),
                401, "invalid_client", true);
        assertOAuthError(tokenRequest(null, "grant_type=client_credentials&client_id=" + clientId),
                400, "invalid_request", false);
        assertOAuthError(tokenRequest(null, formBody(clientId, secret)),
                400, "invalid_request", false);
        assertOAuthError(tokenRequest(null, "grant_type=client_credentials&client_secret=" + secret),
                400, "invalid_request", false);

        Response wrongContentType = given()
                .contentType(ContentType.JSON)
                .body("{\"grant_type\":\"client_credentials\"}")
                .when()
                .post("/v1/auth/token");
        assertOAuthError(wrongContentType, 400, "invalid_request", false);
    }

    @Test
    void invalidClientReasonsAreIndistinguishable() {
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("clientId");
        UUID principalId = UUID.fromString(created.jsonPath().getString("id"));
        String secret = created.jsonPath().getString("clientSecret");

        Response wrongSecret = tokenRequest(basic(clientId, "A".repeat(43)), GRANT);
        Response unknown = tokenRequest(basic(uniqueClientId(),
                ClientSecrets.generate(new SecureRandom())), GRANT);
        Response disabled = disableAndRequest(principalId, clientId, secret);
        String userLogin = uniqueLogin();
        createUser(userLogin, List.of());
        Response user = tokenRequest(basic(userLogin, ClientSecrets.generate(new SecureRandom())), GRANT);

        for (Response response : List.of(wrongSecret, unknown, disabled, user)) {
            assertOAuthError(response, 401, "invalid_client", true);
        }
        String expectedBody = wrongSecret.asString();
        assertEquals(expectedBody, unknown.asString());
        assertEquals(expectedBody, disabled.asString());
        assertEquals(expectedBody, user.asString());
    }

    @Test
    void throttlesRepeatedFailedClientAuthenticationByPairAndIp() {
        Response created = createClient(List.of());
        String clientId = created.jsonPath().getString("clientId");
        String ip = "198.51.100." + (1 + new SecureRandom().nextInt(200));
        String wrongSecret = "A".repeat(43);

        for (int i = 0; i < 5; i++) {
            given()
                    .contentType(FORM)
                    .header("X-Forwarded-For", ip)
                    .header("Authorization", basic(clientId, wrongSecret))
                    .body(GRANT)
                    .when()
                    .post("/v1/auth/token")
                    .then()
                    .statusCode(401);
        }

        Response limited = given()
                .contentType(FORM)
                .header("X-Forwarded-For", ip)
                .header("Authorization", basic(clientId, wrongSecret))
                .body(GRANT)
                .when()
                .post("/v1/auth/token");

        limited.then()
                .statusCode(429)
                .body("error", equalTo("TOO_MANY_REQUESTS"));
        assertNotNull(limited.header("Retry-After"));
    }

    private Response disableAndRequest(UUID id, String clientId, String secret) {
        adminRequest()
                .when()
                .post("/v1/admin/principals/{id}/disable", id.toString())
                .then()
                .statusCode(204);
        return tokenRequest(basic(clientId, secret), GRANT);
    }

    private Response tokenRequest(String authorization, String body) {
        var request = given()
                .contentType(FORM)
                .header("X-Forwarded-For", "203.0.113." + (1 + new SecureRandom().nextInt(200)));
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        if (body != null) {
            request.body(body);
        }
        return request.when().post("/v1/auth/token");
    }

    private static String formBody(String clientId, String secret) {
        return "grant_type=client_credentials&client_id="
                + URLEncoder.encode(clientId, StandardCharsets.UTF_8)
                + "&client_secret=" + URLEncoder.encode(secret, StandardCharsets.UTF_8);
    }

    private static String basic(String clientId, String secret) {
        String raw = clientId + ":" + secret;
        return "Basic " + Base64.getEncoder()
                .encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    private static String basicEncodedParts(String clientId, String secret) {
        String raw = percentEncodeAll(clientId) + ":" + percentEncodeAll(secret);
        return "Basic " + Base64.getEncoder()
                .encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    private static String percentEncodeAll(String value) {
        StringBuilder encoded = new StringBuilder();
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            encoded.append('%').append(String.format("%02X", b));
        }
        return encoded.toString();
    }

    private static void assertOAuthError(
            Response response,
            int status,
            String error,
            boolean expectWwwAuthenticate
    ) {
        response.then()
                .statusCode(status)
                .body("error", equalTo(error))
                .body("error_description", notNullValue())
                .body("error_uri", nullValue());
        assertEquals("no-store", response.header("Cache-Control"));
        assertEquals("no-cache", response.header("Pragma"));
        if (expectWwwAuthenticate) {
            assertEquals("Basic realm=\"keymaster\", charset=\"UTF-8\"",
                    response.header("WWW-Authenticate"));
        } else {
            assertEquals(null, response.header("WWW-Authenticate"));
        }
    }

    private JWKSet fetchJwks() throws Exception {
        String body = given()
                .when()
                .get("/v1/jwks")
                .then()
                .statusCode(200)
                .extract()
                .asString();
        return JWKSet.parse(body);
    }

    private static String uniqueRoleName() {
        return "token-" + UUID.randomUUID().toString().substring(0, 8);
    }
}

package ru.zeker.keymaster.admin;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.quarkus.vertx.VertxContextSupport;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.service.AuthService;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
@TestProfile(AdminUiSessionExpiryIntegrationTest.Profile.class)
class AdminUiSessionExpiryIntegrationTest extends IntegrationTestBase {

    private static final String ORIGIN = AdminUiTestProfile.ORIGIN;
    private static final String COOKIE_NAME = AdminUiTestProfile.COOKIE_NAME;
    private static final Pattern SESSION_COOKIE =
            Pattern.compile(Pattern.quote(COOKIE_NAME) + "=([A-Za-z0-9_-]{43})");

    @Inject
    SigningKeyService signingKeys;

    @Inject
    AdminSessionStore sessionStore;

    @Inject
    AuthService authService;

    @BeforeEach
    void setup() throws Throwable {
        VertxContextSupport.subscribeAndAwait(
                () -> signingKeys.ensureInitialKey(Algorithm.RS256, Instant.now())
                        .ifNoItem().after(TIMEOUT).fail());
        awaitUni(() -> sessionStore.clear());
    }

    @Test
    void expiredSessionIsRejectedPurgedAndItsRefreshTokenRevoked() throws Throwable {
        Response login = given()
                .redirects().follow(false)
                .header("Origin", ORIGIN)
                .contentType("application/x-www-form-urlencoded")
                .formParam("login", AdminUiTestProfile.ADMIN_LOGIN)
                .formParam("password", AdminUiTestProfile.ADMIN_PASSWORD)
                .when()
                .post(ORIGIN + "/login");
        login.then().statusCode(303);
        Matcher matcher = SESSION_COOKIE.matcher(login.getHeader("Set-Cookie"));
        assertTrue(matcher.find());
        String sessionId = matcher.group(1);
        AdminSession session = awaitUni(() -> sessionStore.find(sessionId)).orElseThrow();
        assertEquals(1L, awaitUni(() -> sessionStore.count()));

        Thread.sleep(2500);

        Response after = given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_NAME + "=" + sessionId)
                .when()
                .get(ORIGIN + "/admin");
        after.then().statusCode(303);
        assertEquals("/login", after.getHeader("Location"));
        assertNotNull(after.getHeader("Set-Cookie"));
        assertTrue(after.getHeader("Set-Cookie").contains("Max-Age=0"));
        assertTrue(awaitUni(() -> sessionStore.find(sessionId)).isEmpty());

        AtomicBoolean refreshed = new AtomicBoolean(false);
        VertxContextSupport.subscribeAndAwait(() ->
                authService.refresh(session.refreshToken())
                        .onItem().invoke(() -> refreshed.set(true))
                        .replaceWithVoid()
                        .onFailure().recoverWithNull()
                        .ifNoItem().after(TIMEOUT).fail());
        assertFalse(refreshed.get(), "expired admin session must revoke its refresh token");
    }

    public static class Profile implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            Map<String, String> config = new HashMap<>(new AdminUiTestProfile().getConfigOverrides());
            config.put("keymaster.admin-ui.session-ttl", "PT2S");
            return config;
        }
    }
}

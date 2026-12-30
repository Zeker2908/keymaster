package ru.zeker.keymaster.admin;

import com.bastiaanjansen.otp.TOTPGenerator;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.quarkus.vertx.VertxContextSupport;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.IntegrationTestBase;
import ru.zeker.keymaster.TestPasswords;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionCipher;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.admin.view.FlashMessage;
import ru.zeker.keymaster.config.AdminUiConfig;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.repository.AdminSessionRepository;
import ru.zeker.keymaster.service.AuthService;
import ru.zeker.keymaster.service.key.SigningKeyService;
import ru.zeker.keymaster.util.Secrets;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
@TestProfile(AdminUiTestProfile.class)
class AdminUiIntegrationTest extends IntegrationTestBase {

    private static final String LANGUAGE_COOKIE = ru.zeker.keymaster.admin.i18n.AdminI18n.LANGUAGE_COOKIE;
    private static final String ORIGIN = AdminUiTestProfile.ORIGIN;
    private static final String COOKIE_NAME = AdminUiTestProfile.COOKIE_NAME;
    private static final String COOKIE_HEADER = COOKIE_NAME + "=";
    private static final Pattern SESSION_COOKIE =
            Pattern.compile(Pattern.quote(COOKIE_NAME) + "=([A-Za-z0-9_-]{43})");
    private static final Pattern CSRF_INPUT =
            Pattern.compile("name=\"csrf\" value=\"([^\"]+)\"");

    @Inject
    SigningKeyService signingKeys;

    @Inject
    AdminSessionStore sessionStore;

    @Inject
    AuthService authService;

    @Inject
    AdminSessionRepository sessionRepository;

    @Inject
    AdminSessionCipher sessionCipher;

    @Inject
    AdminUiConfig adminUiConfig;

    @Inject
    SecureRandom secureRandom;

    @Inject
    Clock clock;

    @Test
    void adminUiDefaultsToRussianAndCanSwitchToEnglish() {
        Response loginPage = given().when().get(ORIGIN + "/login");
        loginPage.then().statusCode(200);
        String loginHtml = loginPage.asString();
        assertTrue(loginHtml.contains("lang=\"ru\""));
        assertTrue(loginHtml.contains("Вход"));
        assertTrue(loginHtml.contains("action=\"/language\""));

        Response login = postLogin(AdminUiTestProfile.ADMIN_LOGIN, AdminUiTestProfile.ADMIN_PASSWORD);
        login.then().statusCode(303);
        String sessionId = sessionFromCookie(login.getHeader("Set-Cookie"));
        assertNotNull(sessionId);

        Response dashboard = getPage("/admin", sessionId);
        dashboard.then().statusCode(200);
        String dashboardHtml = dashboard.asString();
        assertTrue(dashboardHtml.contains("lang=\"ru\""));
        assertTrue(dashboardHtml.contains("Панель управления"));
        assertTrue(dashboardHtml.contains("Пользователи"));
        assertTrue(dashboardHtml.contains("Правила доступа"));
        assertFalse(dashboardHtml.contains("Dashboard"));

        Response switched = given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .queryParam("lang", "en")
                .queryParam("return", "/admin")
                .when()
                .get(ORIGIN + "/language");
        switched.then().statusCode(303);
        assertEquals("/admin", switched.getHeader("Location"));
        String languageCookie = switched.getHeader("Set-Cookie");
        assertNotNull(languageCookie);
        assertTrue(languageCookie.contains(LANGUAGE_COOKIE + "=en"));
        assertTrue(languageCookie.contains("Path=/"));

        Response englishDashboard = given()
                .cookie(COOKIE_NAME, sessionId)
                .cookie(LANGUAGE_COOKIE, "en")
                .when()
                .get(ORIGIN + "/admin");
        englishDashboard.then().statusCode(200);
        String englishHtml = englishDashboard.asString();
        assertTrue(englishHtml.contains("lang=\"en\""));
        assertTrue(englishHtml.contains("Dashboard"));
        assertTrue(englishHtml.contains("Access Rules"));
        assertFalse(englishHtml.contains("Панель управления"));

        Response backToRussian = given()
                .redirects().follow(false)
                .cookie(COOKIE_NAME, sessionId)
                .queryParam("lang", "ru")
                .queryParam("return", "/admin")
                .when()
                .get(ORIGIN + "/language");
        backToRussian.then().statusCode(303);
        assertTrue(backToRussian.getHeader("Set-Cookie").contains(LANGUAGE_COOKIE + "=ru"));

        Response unsafeReturn = given()
                .redirects().follow(false)
                .queryParam("lang", "en")
                .queryParam("return", "https://evil.example/")
                .when()
                .get(ORIGIN + "/language");
        unsafeReturn.then().statusCode(303);
        assertEquals("/admin", unsafeReturn.getHeader("Location"));
    }

    @BeforeEach
    void ensureSigningKey() throws Throwable {
        VertxContextSupport.subscribeAndAwait(
                () -> signingKeys.ensureInitialKey(Algorithm.RS256, Instant.now())
                        .ifNoItem()
                        .after(TIMEOUT)
                        .fail());
        awaitUni(() -> sessionStore.clear());
    }

    @Test
    void loginCreatesHardenedSessionAndRendersDashboard() {
        Response login = postLogin(AdminUiTestProfile.ADMIN_LOGIN, AdminUiTestProfile.ADMIN_PASSWORD);

        login.then().statusCode(303);
        assertEquals("/admin", login.getHeader("Location"));
        String setCookie = login.getHeader("Set-Cookie");
        assertNotNull(setCookie);
        assertTrue(setCookie.contains(COOKIE_NAME + "="));
        assertTrue(setCookie.contains("Path=/"));
        assertTrue(setCookie.contains("HttpOnly"));
        assertTrue(setCookie.contains("Secure"));
        assertTrue(setCookie.contains("SameSite=Strict"));
        assertFalse(setCookie.contains("Domain="));

        String sessionId = sessionFromCookie(setCookie);
        assertNotNull(sessionId);
        assertEquals(43, sessionId.length());

        Response page = getPage("/admin", sessionId);
        page.then().statusCode(200);
        String html = page.asString();
        assertTrue(html.contains("Панель управления"));
        assertTrue(html.contains("Пользователи"));
        assertTrue(html.contains("API-клиенты"));
        assertTrue(html.contains("KeyMaster"));
        assertTrue(html.contains("v1.5.0"));
        assertFalse(html.contains("accessToken"));
        assertFalse(html.contains("refreshToken"));
        assertFalse(html.contains(sessionId));
        assertFalse(html.contains(AdminUiTestProfile.ADMIN_PASSWORD));
        assertTrue(html.contains("data-modal=\"change-password\""));
        assertTrue(html.contains("href=\"/admin/security\""));
        assertTrue(html.contains("Безопасность"));
        assertTrue(html.contains("data-form-error"));
        assertTrue(html.contains("\"includeIndicatorStyles\":false"));
        int appScript = html.indexOf("/admin/assets/js/app.js");
        int alpineScript = html.indexOf("/admin/assets/js/alpine-csp.min.js");
        int lucideScript = html.indexOf("/admin/assets/js/lucide.min.js");
        assertTrue(appScript > 0 && alpineScript > appScript && lucideScript > alpineScript,
                "Alpine must initialize after app.js registers its CSP components");

        String csrf = csrfFrom(html);
        assertNotNull(csrf);
        assertEquals(43, csrf.length());
        assertNotEquals(sessionId, csrf);
    }

    @Test
    void totpAdminLoginRequiresSecondStepAndPrincipalResetRevokesTotp() {
        String login = uniqueLogin();
        Response created = createUser(login, List.of("admin"));
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        try {
            Response setup = given()
                    .header(USER_ID_HEADER, userId.toString())
                    .contentType(ContentType.JSON)
                    .body(Map.of("password", VALID_PASSWORD))
                    .when()
                    .post("/v1/auth/totp/setup");
            setup.then().statusCode(200);
            String secret = setup.jsonPath().getString("secret");

            Response confirm = given()
                    .header(USER_ID_HEADER, userId.toString())
                    .contentType(ContentType.JSON)
                    .body(Map.of("code", new TOTPGenerator.Builder(secret).build().at(Instant.now())))
                    .when()
                    .post("/v1/auth/totp/confirm");
            confirm.then().statusCode(200);
            List<String> recoveryCodes = confirm.jsonPath().getList("recoveryCodes", String.class);
            assertEquals(10, recoveryCodes.size());

            Response firstStep = postLogin(login, VALID_PASSWORD);
            firstStep.then().statusCode(200);
            assertNull(firstStep.getHeader("Set-Cookie"));
            String totpHtml = firstStep.asString();
            assertTrue(totpHtml.contains("action=\"/login/totp\""));
            assertTrue(totpHtml.contains("name=\"challengeId\""));
            Matcher challengeMatcher = Pattern.compile("name=\"challengeId\" value=\"([^\"]+)\"")
                    .matcher(totpHtml);
            assertTrue(challengeMatcher.find());
            String challengeId = challengeMatcher.group(1);
            assertTrue(challengeId.matches("[A-Za-z0-9_-]{43}"));

            Response wrongCode = postTotp(challengeId, "bad-code");
            wrongCode.then().statusCode(401);
            assertNull(wrongCode.getHeader("Set-Cookie"));
            assertTrue(wrongCode.asString().contains("action=\"/login/totp\""));
            assertTrue(wrongCode.asString().contains(challengeId));

            Response verified = postTotp(challengeId, recoveryCodes.get(0));
            verified.then().statusCode(303);
            assertEquals("/admin", verified.getHeader("Location"));
            String sessionId = sessionFromCookie(verified.getHeader("Set-Cookie"));
            assertNotNull(sessionId);

            Response dashboard = getPage("/admin", sessionId);
            dashboard.then().statusCode(200);
            assertTrue(dashboard.asString().contains("Панель управления"));

            Response principalPage = getPage("/admin/principals/" + userId, sessionId);
            principalPage.then().statusCode(200);
            String principalHtml = principalPage.asString();
            assertTrue(principalHtml.contains("data-modal=\"reset-totp\""));
            assertTrue(principalHtml.contains("/admin/principals/" + userId + "/reset-totp"));
            String csrf = csrfFrom(principalHtml);
            assertNotNull(csrf);

            Response reset = htmxPost(sessionId, csrf, "/admin/principals/" + userId + "/reset-totp", Map.of());
            reset.then().statusCode(200);

            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.totp_credential
                    WHERE principal_id = $1
                    """, userId));
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.totp_recovery_code
                    WHERE principal_id = $1
                    """, userId));
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'totp.reset'
                      AND target_type = 'user'
                      AND target_id = $1
                    """, userId.toString()));

            Response loginAfterReset = postLogin(login, VALID_PASSWORD);
            loginAfterReset.then().statusCode(303);
            assertEquals("/admin", loginAfterReset.getHeader("Location"));
        } finally {
            cleanupPrincipal(userId);
        }
    }

    @Test
    void totpCanBeEnabledConfirmedAndDisabledFromAdminSecurityPage() throws Throwable {
        String login = uniqueLogin();
        UUID userId = UUID.fromString(createUser(login, List.of("admin")).jsonPath().getString("id"));
        try {
            String session = loginAndSession(login, VALID_PASSWORD);
            Response security = getPage("/admin/security", session);
            security.then().statusCode(200);
            String securityHtml = security.asString();
            assertTrue(securityHtml.contains("Управляйте двухфакторной аутентификацией"));
            assertTrue(securityHtml.contains("action=\"/admin/security/totp/setup\""));
            assertFalse(securityHtml.contains("action=\"/admin/security/totp/disable\""));
            String csrf = csrfFrom(securityHtml);
            assertNotNull(csrf);

            Response wrongPassword = formPost(session, csrf, "/admin/security/totp/setup",
                    Map.of("password", "WrongCurrentPassword123!"));
            wrongPassword.then().statusCode(303);
            assertEquals("/admin/security", wrongPassword.getHeader("Location"));
            Response wrongPasswordPage = getPage("/admin/security", session);
            wrongPasswordPage.then().statusCode(200);
            assertTrue(wrongPasswordPage.asString().contains("Неверный текущий пароль"));

            Response setup = formPost(session, csrf, "/admin/security/totp/setup",
                    Map.of("password", VALID_PASSWORD));
            setup.then().statusCode(303);
            assertEquals("/admin/security", setup.getHeader("Location"));

            Response pendingPage = getPage("/admin/security", session);
            pendingPage.then().statusCode(200);
            String pendingHtml = pendingPage.asString();
            assertTrue(pendingHtml.contains("Подтвердите настройку TOTP"));
            assertTrue(pendingHtml.contains("action=\"/admin/security/totp/confirm\""));
            assertTrue(pendingHtml.contains("id=\"totp-qr\""));
            Matcher qrMatcher = Pattern.compile(
                    "id=\"totp-qr\"[^>]*src=\"data:image/svg\\+xml;base64,([^\"]+)\"")
                    .matcher(pendingHtml);
            assertTrue(qrMatcher.find());
            String qrSvg = new String(Base64.getDecoder().decode(qrMatcher.group(1)),
                    StandardCharsets.UTF_8);
            assertTrue(qrSvg.startsWith("<svg "));
            assertTrue(qrSvg.contains("<path "));
            String secret = elementById(pendingHtml, "totp-secret");
            assertNotNull(secret);
            assertTrue(secret.matches("[A-Z2-7]+"));

            Response wrongCode = formPost(session, csrf, "/admin/security/totp/confirm",
                    Map.of("code", "000000"));
            wrongCode.then().statusCode(303);
            assertEquals("/admin/security", wrongCode.getHeader("Location"));
            Response wrongCodePage = getPage("/admin/security", session);
            wrongCodePage.then().statusCode(200);
            String wrongCodeHtml = wrongCodePage.asString();
            assertTrue(wrongCodeHtml.contains("Неверный код подтверждения или восстановления"));
            assertEquals(secret, elementById(wrongCodeHtml, "totp-secret"));

            String code = new TOTPGenerator.Builder(secret).build().at(Instant.now());
            Response confirmed = formPost(session, csrf, "/admin/security/totp/confirm",
                    Map.of("code", code));
            confirmed.then().statusCode(200);
            String recoveryHtml = confirmed.asString();
            assertTrue(recoveryHtml.contains("Сохраните коды восстановления сейчас"));
            assertTrue(confirmed.getHeader("Set-Cookie").contains("Max-Age=0"));
            List<String> recoveryCodes = recoveryCodesFrom(recoveryHtml);
            assertEquals(10, recoveryCodes.size());
            assertTrue(recoveryHtml.contains("Все сессии отозваны"));

            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.totp_credential
                    WHERE principal_id = $1 AND confirmed_at IS NOT NULL
                    """, userId));
            assertEquals(10L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.totp_recovery_code
                    WHERE principal_id = $1 AND used_at IS NULL
                    """, userId));
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'totp.enabled' AND target_id = $1
                    """, userId.toString()));

            Response staleSession = getPage("/admin/security", session);
            staleSession.then().statusCode(303);
            assertEquals("/login", staleSession.getHeader("Location"));

            Response loginStep = postLogin(login, VALID_PASSWORD);
            loginStep.then().statusCode(200);
            Matcher challengeMatcher = Pattern.compile("name=\"challengeId\" value=\"([^\"]+)\"")
                    .matcher(loginStep.asString());
            assertTrue(challengeMatcher.find());
            Response verified = postTotp(challengeMatcher.group(1), recoveryCodes.get(0));
            verified.then().statusCode(303);
            String enabledSession = sessionFromCookie(verified.getHeader("Set-Cookie"));
            assertNotNull(enabledSession);

            Response enabledPage = getPage("/admin/security", enabledSession);
            enabledPage.then().statusCode(200);
            String enabledHtml = enabledPage.asString();
            assertTrue(enabledHtml.contains("Защита TOTP включена для вашей учётной записи"));
            assertTrue(enabledHtml.contains("action=\"/admin/security/totp/disable\""));
            String enabledCsrf = csrfFrom(enabledHtml);
            assertNotNull(enabledCsrf);

            Response wrongDisablePassword = formPost(enabledSession, enabledCsrf,
                    "/admin/security/totp/disable", Map.of(
                            "password", "WrongCurrentPassword123!",
                            "code", recoveryCodes.get(1)
                    ));
            wrongDisablePassword.then().statusCode(303);
            assertEquals("/admin/security", wrongDisablePassword.getHeader("Location"));
            assertTrue(getPage("/admin/security", enabledSession).asString()
                    .contains("Неверный текущий пароль"));

            Response disabled = formPost(enabledSession, enabledCsrf,
                    "/admin/security/totp/disable", Map.of(
                            "password", VALID_PASSWORD,
                            "code", recoveryCodes.get(1)
                    ));
            disabled.then().statusCode(303);
            assertEquals("/login?totpDisabled=1", disabled.getHeader("Location"));
            assertTrue(disabled.getHeader("Set-Cookie").contains("Max-Age=0"));
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.totp_credential
                    WHERE principal_id = $1
                    """, userId));
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.totp_recovery_code
                    WHERE principal_id = $1
                    """, userId));
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'totp.disabled' AND target_id = $1
                    """, userId.toString()));

            Response notice = getPage("/login?totpDisabled=1", enabledSession);
            notice.then().statusCode(200);
            assertTrue(notice.asString().contains("TOTP отключён. Войдите снова."));

            Response loginAfterDisable = postLogin(login, VALID_PASSWORD);
            loginAfterDisable.then().statusCode(303);
            assertEquals("/admin", loginAfterDisable.getHeader("Location"));
        } finally {
            cleanupPrincipal(userId);
        }
    }

    @Test
    void passwordChangeValidatesUpdatesPasswordRevokesSessionsAndAudits() throws Throwable {
        String login = uniqueLogin();
        String newPassword = TestPasswords.strong();
        Response created = createUser(login, List.of("admin"));
        UUID userId = UUID.fromString(created.jsonPath().getString("id"));
        try {
            String session = loginAndSession(login, VALID_PASSWORD);
            String oldRefreshToken = awaitUni(() -> sessionStore.find(session)).orElseThrow().refreshToken();
            Response dashboard = getPage("/admin", session);
            dashboard.then().statusCode(200);
            assertFalse(dashboard.asString().contains("data-modal-auto-open"));
            String csrf = csrfFrom(dashboard.asString());
            assertNotNull(csrf);

            Response mismatch = htmxPost(session, csrf, "/admin/change-password", Map.of(
                    "currentPassword", VALID_PASSWORD,
                    "newPassword", newPassword,
                    "confirmPassword", newPassword + "-different"
            ));
            mismatch.then().statusCode(400);
            assertTrue(mismatch.getContentType().contains("application/json"));
            assertTrue(mismatch.asString().contains("New password and confirmation do not match"));

            Response wrongCurrent = htmxPost(session, csrf, "/admin/change-password", Map.of(
                    "currentPassword", "WrongCurrentPassword123!",
                    "newPassword", newPassword,
                    "confirmPassword", newPassword
            ));
            wrongCurrent.then().statusCode(401);
            assertTrue(wrongCurrent.getContentType().contains("application/json"));
            assertTrue(wrongCurrent.asString().contains("Invalid current password"));
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'credentials.changed_at'
                      AND target_type = 'user'
                      AND target_id = $1
                    """, userId.toString()));

            Response changed = htmxPost(session, csrf, "/admin/change-password", Map.of(
                    "currentPassword", VALID_PASSWORD,
                    "newPassword", newPassword,
                    "confirmPassword", newPassword
            ));
            changed.then().statusCode(200);
            assertEquals("/login?passwordChanged=1", changed.getHeader("HX-Redirect"));
            assertNotNull(changed.getHeader("Set-Cookie"));
            assertTrue(changed.getHeader("Set-Cookie").contains("Max-Age=0"));
            assertTrue(awaitUni(() -> sessionStore.find(session)).isEmpty());
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'credentials.changed_at'
                      AND target_type = 'user'
                      AND target_id = $1
                    """, userId.toString()));

            java.util.concurrent.atomic.AtomicBoolean refreshed =
                    new java.util.concurrent.atomic.AtomicBoolean(false);
            VertxContextSupport.subscribeAndAwait(() ->
                    authService.refresh(oldRefreshToken)
                            .onItem().invoke(() -> refreshed.set(true))
                            .replaceWithVoid()
                            .onFailure().recoverWithNull()
                            .ifNoItem().after(TIMEOUT).fail());
            assertFalse(refreshed.get(), "changing password must revoke refresh tokens");

            Response notice = given().when().get(ORIGIN + "/login?passwordChanged=1");
            notice.then().statusCode(200);
            assertTrue(notice.asString().contains("Пароль изменён"));

            Response oldPassword = postLogin(login, VALID_PASSWORD);
            oldPassword.then().statusCode(401);

            Response newPasswordLogin = postLogin(login, newPassword);
            newPasswordLogin.then().statusCode(303);
            String newSession = sessionFromCookie(newPasswordLogin.getHeader("Set-Cookie"));
            assertNotNull(newSession);
            Response newDashboard = getPage("/admin", newSession);
            newDashboard.then().statusCode(200);
        } finally {
            cleanupPrincipal(userId);
        }
    }

    @Test
    void loginRejectsWrongOriginAndWrongCredentials() {
        Response badOrigin = given()
                .redirects().follow(false)
                .header("Origin", "http://evil.example")
                .contentType("application/x-www-form-urlencoded")
                .formParam("login", AdminUiTestProfile.ADMIN_LOGIN)
                .formParam("password", AdminUiTestProfile.ADMIN_PASSWORD)
                .when()
                .post(ORIGIN + "/login");
        badOrigin.then().statusCode(403);
        assertTrue(badOrigin.asString().contains("Недопустимый источник запроса"));
        assertEquals(null, badOrigin.getHeader("Set-Cookie"));

        Response wrongPassword = postLogin(AdminUiTestProfile.ADMIN_LOGIN, "WrongPassword123!");
        wrongPassword.then().statusCode(401);
        assertEquals(null, wrongPassword.getHeader("Set-Cookie"));

        given().redirects().follow(false)
                .when().get(ORIGIN + "/login")
                .then().statusCode(200)
                .body(org.hamcrest.Matchers.containsString("Вход"));
    }

    @Test
    void reverseProxyHttpsOriginIsAccepted() {
        Response login = given()
                .redirects().follow(false)
                .header("Origin", "https://127.0.0.1:" + AdminUiTestProfile.PORT)
                .header("X-Forwarded-Proto", "https")
                .contentType("application/x-www-form-urlencoded")
                .formParam("login", AdminUiTestProfile.ADMIN_LOGIN)
                .formParam("password", AdminUiTestProfile.ADMIN_PASSWORD)
                .when()
                .post(ORIGIN + "/login");
        login.then().statusCode(303);
        String sessionId = sessionFromCookie(login.getHeader("Set-Cookie"));
        assertNotNull(sessionId);
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        String role = "ui-proxy-role-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        Response created = given()
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", "https://127.0.0.1:" + AdminUiTestProfile.PORT)
                .header("X-Forwarded-Proto", "https")
                .header("HX-Request", "true")
                .header("X-CSRF-Token", csrf)
                .contentType("application/x-www-form-urlencoded")
                .formParam("name", role)
                .formParam("description", "Created through reverse proxy headers")
                .when()
                .post(ORIGIN + "/admin/roles");
        created.then().statusCode(200);
        assertEquals("true", created.getHeader("HX-Refresh"));

        Response wrongScheme = given()
                .redirects().follow(false)
                .header("Origin", "http://127.0.0.1:" + AdminUiTestProfile.PORT)
                .header("X-Forwarded-Proto", "https")
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("X-CSRF-Token", csrf)
                .contentType("application/x-www-form-urlencoded")
                .formParam("name", role + "-2")
                .formParam("description", "Must be rejected")
                .when()
                .post(ORIGIN + "/admin/roles");
        wrongScheme.then().statusCode(403);
        pool.preparedQuery("DELETE FROM keymaster.role WHERE name = $1")
                .execute(io.vertx.mutiny.sqlclient.Tuple.of(role))
                .await().atMost(TIMEOUT);
    }

    @Test
    void nonAdminIsDeniedAndNoSessionIsCreated() {
        String login = uniqueLogin();
        createUser(login, List.of());

        Response response = postLogin(login, VALID_PASSWORD);

        response.then().statusCode(403);
        assertEquals(null, response.getHeader("Set-Cookie"));
        assertTrue(response.asString().contains("требуется роль администратора"));
        assertEquals(0L, awaitUni(() -> sessionStore.count()));
    }

    @Test
    void unauthenticatedAndTamperedSessionsRedirectToLogin() {
        Response noCookie = given().redirects().follow(false)
                .when().get(ORIGIN + "/admin");
        noCookie.then().statusCode(303);
        assertEquals("/login", noCookie.getHeader("Location"));

        Response badCookie = getPage("/admin", "A".repeat(43));
        badCookie.then().statusCode(303);
        assertEquals("/login", badCookie.getHeader("Location"));

        Response htmx = given().redirects().follow(false)
                .header("HX-Request", "true")
                .header("Cookie", COOKIE_HEADER + "A".repeat(43))
                .when().get(ORIGIN + "/admin/users/content");
        htmx.then().statusCode(200);
        assertEquals("/login", htmx.getHeader("HX-Redirect"));
    }

    @Test
    void rootRedirectsBasedOnSession() {
        given().redirects().follow(false)
                .when().get(ORIGIN + "/")
                .then().statusCode(302)
                .header("Location", "/login");

        String session = loginAndSession();
        given().redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + session)
                .when().get(ORIGIN + "/")
                .then().statusCode(302)
                .header("Location", "/admin");
    }

    @Test
    void logoutRevokesSessionAndRefreshToken() throws Throwable {
        String sessionId = loginAndSession();
        AdminSession session = awaitUni(() -> sessionStore.find(sessionId)).orElseThrow();
        String refreshToken = session.refreshToken();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());

        Response logout = given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", ORIGIN)
                .contentType("application/x-www-form-urlencoded")
                .formParam("csrf", csrf)
                .when()
                .post(ORIGIN + "/logout");

        logout.then().statusCode(303);
        assertEquals("/login", logout.getHeader("Location"));
        String cleared = logout.getHeader("Set-Cookie");
        assertNotNull(cleared);
        assertTrue(cleared.contains("Max-Age=0"));
        assertTrue(awaitUni(() -> sessionStore.find(sessionId)).isEmpty());

        Response after = getPage("/admin", sessionId);
        after.then().statusCode(303);
        assertEquals("/login", after.getHeader("Location"));

        java.util.concurrent.atomic.AtomicBoolean refreshed =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        VertxContextSupport.subscribeAndAwait(() ->
                authService.refresh(refreshToken)
                        .onItem().invoke(() -> refreshed.set(true))
                        .replaceWithVoid()
                        .onFailure().recoverWithNull()
                        .ifNoItem().after(TIMEOUT).fail());
        assertFalse(refreshed.get(), "refresh token must be revoked on logout");
    }

    @Test
    void refreshRevocationForcesReLogin() throws Throwable {
        String sessionId = loginAndSession();
        AdminSession session = awaitUni(() -> sessionStore.find(sessionId)).orElseThrow();
        String refreshToken = session.refreshToken();
        VertxContextSupport.subscribeAndAwait(() ->
                authService.logout(refreshToken)
                        .ifNoItem().after(TIMEOUT).fail());

        Thread.sleep(6500);
        Response after = getPage("/admin", sessionId);
        after.then().statusCode(303);
        assertEquals("/login", after.getHeader("Location"));
        assertTrue(after.getHeader("Set-Cookie").contains("Max-Age=0"));
        assertTrue(awaitUni(() -> sessionStore.find(sessionId)).isEmpty());
    }

    @Test
    void logoutRequiresCsrfToken() {
        String sessionId = loginAndSession();
        Response withoutCsrf = given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", ORIGIN)
                .when().post(ORIGIN + "/logout");
        withoutCsrf.then().statusCode(403);
        assertTrue(awaitUni(() -> sessionStore.find(sessionId)).isPresent());

        Response badOrigin = given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", "https://evil.example")
                .when().post(ORIGIN + "/logout");
        badOrigin.then().statusCode(403);
        assertTrue(awaitUni(() -> sessionStore.find(sessionId)).isPresent());
    }

    @Test
    void mutationsRequireCsrfAndSameOrigin() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        String role = "it-role-" + java.util.UUID.randomUUID().toString().substring(0, 8);

        Response noCsrf = given()
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", ORIGIN)
                .contentType("application/x-www-form-urlencoded")
                .formParam("name", role)
                .formParam("description", "Missing csrf test role")
                .when().post(ORIGIN + "/admin/roles");
        noCsrf.then().statusCode(403);
        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.role WHERE name = $1", role));

        Response badCsrf = given()
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", ORIGIN)
                .contentType("application/x-www-form-urlencoded")
                .formParam("csrf", "wrong")
                .formParam("name", role)
                .formParam("description", "Bad csrf test role")
                .when().post(ORIGIN + "/admin/roles");
        badCsrf.then().statusCode(403);
        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.role WHERE name = $1", role));

        Response badOrigin = given()
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", "http://evil.example")
                .header("HX-Request", "true")
                .contentType("application/x-www-form-urlencoded")
                .formParam("csrf", csrf)
                .formParam("name", role)
                .formParam("description", "Bad origin test role")
                .when().post(ORIGIN + "/admin/roles");
        badOrigin.then().statusCode(403);
        assertEquals("Недопустимый источник запроса", badOrigin.jsonPath().getString("message"));
        assertEquals(0L, count("SELECT count(*) AS c FROM keymaster.role WHERE name = $1", role));
    }

    @Test
    void htmxMutationCreatesRoleWithFlashAndAudit() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        String role = "it-role-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        try {
            Response created = htmxPost(sessionId, csrf, "/admin/roles", Map.of(
                    "name", role,
                    "description", "Created through Admin UI"
            ));
            created.then().statusCode(200);
            assertEquals("true", created.getHeader("HX-Refresh"));
            assertEquals(1L, count("SELECT count(*) AS c FROM keymaster.role WHERE name = $1", role));

            Response reloaded = getPage("/admin/roles", sessionId);
            reloaded.then().statusCode(200);
            assertTrue(reloaded.asString().contains("Роль создана"));
            assertTrue(reloaded.asString().contains(role));
        } finally {
            pool.preparedQuery("DELETE FROM keymaster.role WHERE name = $1 AND NOT EXISTS (SELECT 1 FROM keymaster.principal_role pr WHERE pr.role_id = role.id)")
                    .execute(io.vertx.mutiny.sqlclient.Tuple.of(role))
                    .await().atMost(TIMEOUT);
        }
    }

    @Test
    void htmxMutationFailureReturnsJsonError() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());

        Response response = htmxPost(sessionId, csrf, "/admin/roles", Map.of(
                "name", "Invalid Role Name",
                "description", "Should fail validation"
        ));

        response.then().statusCode(400);
        assertEquals(400, response.jsonPath().getInt("status"));
        assertNotNull(response.jsonPath().getString("message"));
    }

    @Test
    void concurrentRequestsCoalesceTokenRefresh() throws Exception {
        String sessionId = loginAndSession();
        Thread.sleep(6500);
        AdminSession before = awaitUni(() -> sessionStore.find(sessionId)).orElseThrow();
        String refreshBefore = before.refreshToken();
        long rowsBefore = count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                """, before.userId());

        int requests = 6;
        var executor = java.util.concurrent.Executors.newFixedThreadPool(requests);
        try {
            var latch = new java.util.concurrent.CountDownLatch(1);
            List<java.util.concurrent.Future<Response>> futures = new java.util.ArrayList<>();
            for (int i = 0; i < requests; i++) {
                futures.add(executor.submit(() -> {
                    latch.await();
                    return getPage("/admin", sessionId);
                }));
            }
            latch.countDown();
            for (var future : futures) {
                future.get(30, java.util.concurrent.TimeUnit.SECONDS).then().statusCode(200);
            }
        } finally {
            executor.shutdownNow();
        }

        AdminSession after = awaitUni(() -> sessionStore.find(sessionId)).orElseThrow();
        assertFalse(refreshBefore.equals(after.refreshToken()), "refresh token must rotate");
        long rowsAfter = count("""
                SELECT count(*) AS c
                FROM keymaster.refresh_token
                WHERE principal_id = $1
                """, after.userId());
        assertEquals(rowsBefore + 1, rowsAfter,
                "all concurrent requests must share one refresh rotation");
    }

    @Test
    void allSectionsAndFragmentsRenderWithRealData() {
        String sessionId = loginAndSession();
        String role = "ui-role-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        createRole(role).then().statusCode(201);
        String userLogin = uniqueLogin();
        Response user = createUser(userLogin, List.of(role));
        String userId = user.jsonPath().getString("id");
        String clientLogin = uniqueClientId();
        Response client = postClient(clientLogin, List.of());
        client.then().statusCode(201);
        String clientId = client.jsonPath().getString("id");

        Response dashboard = getPage("/admin", sessionId);
        dashboard.then().statusCode(200);
        assertTrue(dashboard.asString().contains("Панель управления"));
        assertTrue(dashboard.asString().contains("KeyMaster"));

        Response users = getPage("/admin/users?search=" + userLogin, sessionId);
        users.then().statusCode(200);
        assertTrue(users.asString().contains(userLogin));
        assertTrue(users.asString().contains(role));
        assertTrue(users.asString().contains("Пользователи"));

        Response usersContent = getPage("/admin/users/content?search=" + userLogin, sessionId);
        usersContent.then().statusCode(200);
        assertTrue(usersContent.asString().contains(userLogin));
        assertFalse(usersContent.asString().contains("<html"));

        Response clients = getPage("/admin/clients?search=" + clientLogin, sessionId);
        clients.then().statusCode(200);
        assertTrue(clients.asString().contains(clientLogin));
        assertTrue(clients.asString().contains("API-клиент"));

        Response clientsContent = getPage("/admin/clients/content?search=" + clientLogin, sessionId);
        clientsContent.then().statusCode(200);
        assertTrue(clientsContent.asString().contains(clientLogin));

        Response userDetail = getPage("/admin/principals/" + userId, sessionId);
        userDetail.then().statusCode(200);
        String userHtml = userDetail.asString();
        assertTrue(userHtml.contains(userLogin));
        assertTrue(userHtml.contains("Сбросить пароль"));
        assertTrue(userHtml.contains(role));

        Response clientDetail = getPage("/admin/principals/" + clientId, sessionId);
        clientDetail.then().statusCode(200);
        assertTrue(clientDetail.asString().contains(clientLogin));
        assertTrue(clientDetail.asString().contains("Сменить секрет клиента"));

        Response roles = getPage("/admin/roles", sessionId);
        roles.then().statusCode(200);
        assertTrue(roles.asString().contains("Роли и делегирования"));
        assertTrue(roles.asString().contains(role));
        assertTrue(roles.asString().contains("Иерархия делегирований"));

        Response rules = getPage("/admin/rules?role=admin&roleService=keymaster&publicService=keymaster", sessionId);
        rules.then().statusCode(200);
        assertTrue(rules.asString().contains("Правила ролей"));
        assertTrue(rules.asString().contains("Публичные правила"));
        assertTrue(rules.asString().contains("/api/keymaster/v1/admin/**") || rules.asString().contains("/api/keymaster/v1/admin/"));

        Response rulesContent = getPage("/admin/rules/content?role=admin&roleService=keymaster&publicService=keymaster", sessionId);
        rulesContent.then().statusCode(200);
        assertTrue(rulesContent.asString().contains("Правила ролей"));
        assertFalse(rulesContent.asString().contains("<html"));

        Response keys = getPage("/admin/keys", sessionId);
        keys.then().statusCode(200);
        assertTrue(keys.asString().contains("Жизненный цикл ключей"));
        assertTrue(keys.asString().contains("Ключи подписи"));

        Response audit = getPage("/admin/audit?action=role.created&targetType=role", sessionId);
        audit.then().statusCode(200);
        assertTrue(audit.asString().contains("Журнал аудита"));
        assertTrue(audit.asString().contains("role.created"));

        Response auditContent = getPage("/admin/audit/content?action=role.created&targetType=role", sessionId);
        auditContent.then().statusCode(200);
        assertTrue(auditContent.asString().contains("role.created"));
        assertFalse(auditContent.asString().contains("<html"));

        Response missing = getPage("/admin/principals/00000000-0000-0000-0000-000000000000", sessionId);
        missing.then().statusCode(404);
        assertTrue(missing.asString().contains("Not found") || missing.asString().contains("not found"));
    }

    @Test
    void staticAssetsAndSecurityHeadersAreServedSafely() {
        Response css = given().when().get(ORIGIN + "/admin/assets/css/admin.css");
        css.then().statusCode(200);
        assertTrue(css.getHeader("Content-Type").contains("text/css"));
        assertTrue(css.asString().contains(".app-shell"));
        assertTrue(css.asString().contains("scrollbar-gutter:stable"));
        assertTrue(css.asString().contains("[data-lucide]"));
        assertTrue(css.getHeader("Content-Security-Policy").contains("default-src 'self'"));
        assertEquals("DENY", css.getHeader("X-Frame-Options"));
        assertEquals("nosniff", css.getHeader("X-Content-Type-Options"));
        assertEquals("no-store", css.getHeader("Cache-Control"));

        Response login = given().redirects().follow(false).when().get(ORIGIN + "/login");
        login.then().statusCode(200);
        assertTrue(login.asString().contains("data-lucide"));
        assertFalse(login.asString().contains("<script src=\"https://"));
        assertTrue(login.getHeader("Content-Security-Policy").contains("script-src 'self'"));

        Response traversal = given().redirects().follow(false)
                .when().get(ORIGIN + "/admin/assets/../templates/admin/base.html");
        assertTrue(traversal.statusCode() != 200);
        assertFalse(traversal.asString().contains("{#include"));
        Response encodedTraversal = given().redirects().follow(false)
                .urlEncodingEnabled(false)
                .when().get(ORIGIN + "/admin/assets/%2e%2e/templates/admin/base.html");
        assertTrue(encodedTraversal.statusCode() != 200);
        assertFalse(encodedTraversal.asString().contains("{#include"));

        Response notFound = given().when().get(ORIGIN + "/admin/assets/missing.css");
        notFound.then().statusCode(404);
    }

    @Test
    void userHtmxLifecycleActionsPersistAndAudit() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        String role = "ui-user-role-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        createRole(role).then().statusCode(201);
        String login = uniqueLogin();
        String password = VALID_PASSWORD;

        Response created = htmxPost(sessionId, csrf, "/admin/users", Map.of(
                "login", login,
                "password", password
        ));
        created.then().statusCode(200);
        assertEquals("true", created.getHeader("HX-Refresh"));
        UUID userId = java.util.UUID.fromString(principalIdByLogin(login));
        try {
            Response users = getPage("/admin/users?search=" + login, sessionId);
            users.then().statusCode(200);
            assertTrue(users.asString().contains("Пользователь создан"));
            assertTrue(users.asString().contains(login));

            Response assign = htmxPost(sessionId, csrf, "/admin/principals/" + userId + "/roles/assign",
                    Map.of("role", role));
            assign.then().statusCode(200);
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.principal_role pr
                    JOIN keymaster.role r ON r.id = pr.role_id
                    WHERE pr.principal_id = $1 AND r.name = $2
                    """, userId, role));

            Response detail = getPage("/admin/principals/" + userId, sessionId);
            detail.then().statusCode(200);
            assertTrue(detail.asString().contains("Роль назначена"));
            assertTrue(detail.asString().contains(role));

            Response revoke = htmxPost(sessionId, csrf, "/admin/principals/" + userId + "/roles/revoke",
                    Map.of("role", role));
            revoke.then().statusCode(200);
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.principal_role pr
                    JOIN keymaster.role r ON r.id = pr.role_id
                    WHERE pr.principal_id = $1 AND r.name = $2
                    """, userId, role));

            Response disable = htmxPost(sessionId, csrf, "/admin/principals/" + userId + "/disable", Map.of());
            disable.then().statusCode(200);
            assertEquals("DISABLED", scalarString(
                    "SELECT status FROM keymaster.principal WHERE id = $1", userId));

            Response enable = htmxPost(sessionId, csrf, "/admin/principals/" + userId + "/enable", Map.of());
            enable.then().statusCode(200);
            assertEquals("ACTIVE", scalarString(
                    "SELECT status FROM keymaster.principal WHERE id = $1", userId));

            String newPassword = TestPasswords.strong();
            Response reset = htmxPost(sessionId, csrf, "/admin/principals/" + userId + "/reset-password",
                    Map.of("newPassword", newPassword));
            reset.then().statusCode(200);
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'credentials.changed_at'
                      AND target_type = 'user'
                      AND target_id = $1
                    """, userId.toString()));

            Response reLogout = getPage("/admin/users", sessionId);
            reLogout.then().statusCode(200);
            assertTrue(reLogout.asString().contains("Пароль сброшен"));
        } finally {
            cleanupPrincipal(userId);
        }
    }

    @Test
    void clientSecretIsShownOnceAndCanBeRotated() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        String clientId = uniqueClientId();

        Response created = htmxPost(sessionId, csrf, "/admin/clients", Map.of("clientId", clientId));
        created.then().statusCode(200);
        String html = created.asString();
        assertTrue(html.contains("data-modal=\"secret-result\""));
        assertTrue(created.getHeader("HX-Trigger").contains("toast"));
        String secret = extractDisplayedSecret(html);
        assertNotNull(secret);
        assertTrue(secret.length() >= 20);
        assertFalse(html.contains("private"));
        assertFalse(html.toLowerCase().contains("password"));

        UUID id = java.util.UUID.fromString(principalIdByLogin(clientId));
        try {
            Response list = getPage("/admin/clients?search=" + clientId, sessionId);
            list.then().statusCode(200);
            assertTrue(list.asString().contains(clientId));
            assertFalse(list.asString().contains(secret), "client secret must never be rendered again");

            Response detail = getPage("/admin/principals/" + id, sessionId);
            detail.then().statusCode(200);
            assertFalse(detail.asString().contains(secret));

            Response rotated = htmxPost(sessionId, csrf, "/admin/clients/" + id + "/rotate-secret", Map.of());
            rotated.then().statusCode(200);
            String rotatedHtml = rotated.asString();
            assertTrue(rotatedHtml.contains("data-modal=\"secret-result\""));
            String newSecret = extractDisplayedSecret(rotatedHtml);
            assertNotNull(newSecret);
            assertNotEquals(secret, newSecret);

            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'client.secret_rotated'
                      AND target_type = 'client'
                      AND target_id = $1
                    """, id.toString()));
        } finally {
            cleanupPrincipal(id);
        }
    }

    @Test
    void delegationHtmxActionsWork() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        String manager = "ui-manager-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        String assignable = "ui-assign-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);
        try {
            Response added = htmxPost(sessionId, csrf, "/admin/delegations", Map.of(
                    "manager", manager,
                    "assignable", assignable
            ));
            added.then().statusCode(200);
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.role_delegation d
                    JOIN keymaster.role m ON m.id = d.manager_role_id
                    JOIN keymaster.role a ON a.id = d.assignable_role_id
                    WHERE m.name = $1 AND a.name = $2
                    """, manager, assignable));

            Response roles = getPage("/admin/roles", sessionId);
            roles.then().statusCode(200);
            assertTrue(roles.asString().contains("Делегирование добавлено"));
            assertTrue(roles.asString().contains(manager));
            assertTrue(roles.asString().contains(assignable));

            Response removed = htmxPost(sessionId, csrf, "/admin/delegations/delete", Map.of(
                    "manager", manager,
                    "assignable", assignable
            ));
            removed.then().statusCode(200);
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.role_delegation d
                    JOIN keymaster.role m ON m.id = d.manager_role_id
                    JOIN keymaster.role a ON a.id = d.assignable_role_id
                    WHERE m.name = $1 AND a.name = $2
                    """, manager, assignable));
        } finally {
            pool.preparedQuery("""
                    DELETE FROM keymaster.role_delegation d
                    USING keymaster.role m, keymaster.role a
                    WHERE m.id = d.manager_role_id AND a.id = d.assignable_role_id
                      AND (m.name = $1 OR a.name = $1 OR m.name = $2 OR a.name = $2)
                    """)
                    .execute(io.vertx.mutiny.sqlclient.Tuple.of(manager, assignable))
                    .await().atMost(TIMEOUT);
        }
    }

    @Test
    void delegationRuleReminderGuidesOperatorToExplicitGatewayRules() {
        String sessionId = loginAndSession();
        String manager = "ui-mgr-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        String assignable = "ui-asg-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        String clientLogin = uniqueClientId();
        createRole(manager).then().statusCode(201);
        createRole(assignable).then().statusCode(201);
        adminRequest()
                .when()
                .put("/v1/admin/roles/{manager}/delegations/{assignable}", manager, assignable)
                .then()
                .statusCode(204);
        Response client = postClient(clientLogin, List.of(manager));
        String clientId = client.jsonPath().getString("id");

        try {
            Response roles = getPage("/admin/roles", sessionId);
            roles.then().statusCode(200);
            String rolesHtml = roles.asString();
            assertTrue(rolesHtml.contains("data-rule-reminder"));
            assertTrue(rolesHtml.contains("Делегированное управление пользователями требует явных правил шлюза"));
            assertTrue(rolesHtml.contains(manager));
            assertTrue(rolesHtml.contains("POST /api/keymaster/v1/admin/users"));
            assertTrue(rolesHtml.contains("PUT /api/keymaster/v1/admin/users/{id}/password"));
            assertTrue(rolesHtml.contains("/admin/rules?role=" + manager + "&amp;roleService=keymaster"));

            Response clientPage = getPage("/admin/principals/" + clientId, sessionId);
            clientPage.then().statusCode(200);
            assertTrue(clientPage.asString().contains("Для роли менеджера отсутствуют правила шлюза"));
            assertTrue(clientPage.asString().contains("PUT /api/keymaster/v1/admin/users/{id}/password"));

            Response clients = getPage("/admin/clients", sessionId);
            clients.then().statusCode(200);
            assertTrue(clients.asString().contains("Делегированное управление пользователями не предоставляется автоматически"));
            assertTrue(clients.asString().contains(
                    "PUT /api/keymaster/v1/admin/users/&#123;id&#125;/password"));

            adminRequest()
                    .contentType(ContentType.JSON)
                    .body(Map.of(
                            "service", "keymaster",
                            "method", "POST",
                            "path", "/api/keymaster/v1/admin/users"
                    ))
                    .when()
                    .post("/v1/admin/roles/{role}/rules", manager)
                    .then()
                    .statusCode(201);

            String afterOneRule = getPage("/admin/roles", sessionId).asString();
            assertTrue(afterOneRule.contains("data-rule-reminder"));
            assertTrue(afterOneRule.contains("PUT /api/keymaster/v1/admin/users/{id}/password"));
            assertFalse(afterOneRule.contains("POST /api/keymaster/v1/admin/users"));

            adminRequest()
                    .contentType(ContentType.JSON)
                    .body(Map.of(
                            "service", "keymaster",
                            "method", "PUT",
                            "path", "/api/keymaster/v1/admin/users/{id}/password"
                    ))
                    .when()
                    .post("/v1/admin/roles/{role}/rules", manager)
                    .then()
                    .statusCode(201);

            assertFalse(getPage("/admin/roles", sessionId).asString().contains("data-rule-reminder"));
            assertFalse(getPage("/admin/principals/" + clientId, sessionId).asString()
                    .contains("data-rule-reminder"));
        } finally {
            pool.preparedQuery("""
                            DELETE FROM keymaster.role_rule rr
                            USING keymaster.role r
                            WHERE rr.role_id = r.id
                              AND r.name = $1
                            """)
                    .execute(io.vertx.mutiny.sqlclient.Tuple.of(manager))
                    .await().atMost(TIMEOUT);
        }
    }

    @Test
    void accessRuleHtmxActionsWorkAndAudit() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        String role = "ui-rule-role-" + java.util.UUID.randomUUID().toString().substring(0, 8);
        String suffix = java.util.UUID.randomUUID().toString().substring(0, 8);
        String rolePath = "/ui-test/role-" + suffix;
        String publicPath = "/ui-test/public-" + suffix;
        createRole(role).then().statusCode(201);
        try {
            Response added = htmxPost(sessionId, csrf, "/admin/rules/role", Map.of(
                    "role", role,
                    "service", "keymaster",
                    "method", "GET",
                    "path", rolePath
            ));
            added.then().statusCode(200);
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.role_rule rr
                    JOIN keymaster.role r ON r.id = rr.role_id
                    WHERE r.name = $1 AND rr.service = 'keymaster' AND rr.method = 'GET' AND rr.path = $2
                    """, role, rolePath));

            Response rules = getPage("/admin/rules?role=" + role + "&roleService=keymaster", sessionId);
            rules.then().statusCode(200);
            assertTrue(rules.asString().contains("Правило роли добавлено"));
            assertTrue(rules.asString().contains(rolePath));

            UUID roleRuleId = java.util.UUID.fromString(scalarString("""
                    SELECT rr.id::text
                    FROM keymaster.role_rule rr
                    JOIN keymaster.role r ON r.id = rr.role_id
                    WHERE r.name = $1 AND rr.path = $2
                    """, role, rolePath));
            Response deleted = htmxDelete(sessionId, csrf, "/admin/rules/role/" + role + "/" + roleRuleId);
            deleted.then().statusCode(200);
            assertEquals("true", deleted.getHeader("HX-Refresh"));
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.role_rule rr
                    JOIN keymaster.role r ON r.id = rr.role_id
                    WHERE r.name = $1 AND rr.path = $2
                    """, role, rolePath));

            Response publicAdded = htmxPost(sessionId, csrf, "/admin/rules/public", Map.of(
                    "service", "keymaster",
                    "method", "GET",
                    "path", publicPath
            ));
            publicAdded.then().statusCode(200);
            assertEquals(1L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.public_rule
                    WHERE service = 'keymaster' AND method = 'GET' AND path = $1
                    """, publicPath));

            Response publicRules = getPage("/admin/rules?publicService=keymaster", sessionId);
            publicRules.then().statusCode(200);
            assertTrue(publicRules.asString().contains("Публичное правило добавлено"));
            assertTrue(publicRules.asString().contains(publicPath));

            UUID publicRuleId = java.util.UUID.fromString(scalarString("""
                    SELECT id::text FROM keymaster.public_rule
                    WHERE service = 'keymaster' AND method = 'GET' AND path = $1
                    """, publicPath));
            Response publicDeleted = htmxDelete(sessionId, csrf, "/admin/rules/public/" + publicRuleId);
            publicDeleted.then().statusCode(200);
            assertEquals(0L, count("""
                    SELECT count(*) AS c
                    FROM keymaster.public_rule
                    WHERE service = 'keymaster' AND method = 'GET' AND path = $1
                    """, publicPath));

            assertTrue(count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'role_rule.added' AND target_id = $1
                    """, roleRuleId.toString()) >= 1);
            assertTrue(count("""
                    SELECT count(*) AS c
                    FROM keymaster.audit_log
                    WHERE action = 'public_rule.added' AND target_id = $1
                    """, publicRuleId.toString()) >= 1);
        } finally {
            pool.preparedQuery("DELETE FROM keymaster.role_rule WHERE path = $1")
                    .execute(io.vertx.mutiny.sqlclient.Tuple.of(rolePath))
                    .await().atMost(TIMEOUT);
            pool.preparedQuery("DELETE FROM keymaster.public_rule WHERE path = $1")
                    .execute(io.vertx.mutiny.sqlclient.Tuple.of(publicPath))
                    .await().atMost(TIMEOUT);
        }
    }

    @Test
    void signingKeyInvalidScheduleReturnsJsonErrorWithoutSideEffects() {
        String sessionId = loginAndSession();
        String csrf = csrfFrom(getPage("/admin", sessionId).asString());
        long before = count("SELECT count(*) AS c FROM keymaster.signing_key");

        Response response = htmxPost(sessionId, csrf, "/admin/keys", Map.of("algorithm", "INVALID"));
        response.then().statusCode(400);
        assertNotNull(response.jsonPath().getString("message"));
        assertEquals(before, count("SELECT count(*) AS c FROM keymaster.signing_key"));
    }

    @Test
    void sessionsAreSharedThroughDatabaseAndSecretsAreEncryptedAtRest() {
        String sessionId = loginAndSession();
        AdminSession stored = awaitUni(() -> sessionStore.find(sessionId)).orElseThrow();
        String hash = Secrets.sha256Hex(sessionId);
        assertEquals(stored.sessionIdHash(), hash);

        var rows = pool.preparedQuery("""
                        SELECT session_id_hash, secret_ciphertext, secret_nonce, master_key_version
                        FROM keymaster.admin_session
                        WHERE session_id_hash = $1
                        """)
                .execute(io.vertx.mutiny.sqlclient.Tuple.of(hash))
                .await().atMost(TIMEOUT);
        var row = rows.iterator().next();
        assertEquals(hash, row.getString("session_id_hash"));
        byte[] ciphertext = row.getBuffer("secret_ciphertext").getBytes();
        byte[] nonce = row.getBuffer("secret_nonce").getBytes();
        assertEquals(12, nonce.length);
        assertTrue(row.getInteger("master_key_version") > 0);
        assertFalse(containsBytes(ciphertext, stored.accessToken().getBytes(StandardCharsets.UTF_8)));
        assertFalse(containsBytes(ciphertext, stored.refreshToken().getBytes(StandardCharsets.UTF_8)));
        assertFalse(containsBytes(ciphertext, stored.csrfToken().getBytes(StandardCharsets.UTF_8)));

        AdminSessionStore anotherInstance = new AdminSessionStore(
                sessionRepository, sessionCipher, adminUiConfig, secureRandom, clock);
        AdminSession fromOtherInstance = awaitUni(() -> anotherInstance.find(sessionId)).orElseThrow();
        assertEquals(stored.accessToken(), fromOtherInstance.accessToken());
        assertEquals(stored.refreshToken(), fromOtherInstance.refreshToken());
        assertEquals(stored.csrfToken(), fromOtherInstance.csrfToken());

        assertTrue(awaitUni(() -> anotherInstance.setFlash(
                hash, FlashMessage.success("Shared through database"))));
        Response page = getPage("/admin", sessionId);
        page.then().statusCode(200);
        assertTrue(page.asString().contains("Shared through database"));
    }

    private Response formPost(String sessionId, String csrf, String path, Map<String, String> form) {
        var request = given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", ORIGIN)
                .contentType("application/x-www-form-urlencoded")
                .formParam("csrf", csrf);
        form.forEach(request::formParam);
        return request.when().post(ORIGIN + path);
    }

    private static String elementById(String html, String id) {
        Matcher matcher = Pattern.compile("id=\"" + Pattern.quote(id) + "\"[^>]*>([^<]+)<").matcher(html);
        return matcher.find() ? matcher.group(1) : null;
    }

    private static List<String> recoveryCodesFrom(String html) {
        Matcher matcher = Pattern.compile("data-recovery-code>([^<]+)<").matcher(html);
        List<String> codes = new java.util.ArrayList<>();
        while (matcher.find()) {
            codes.add(matcher.group(1));
        }
        return codes;
    }

    private Response postLogin(String login, String password) {
        return given()
                .redirects().follow(false)
                .header("Origin", ORIGIN)
                .contentType("application/x-www-form-urlencoded")
                .formParam("login", login)
                .formParam("password", password)
                .when()
                .post(ORIGIN + "/login");
    }

    private Response postTotp(String challengeId, String code) {
        return given()
                .redirects().follow(false)
                .header("Origin", ORIGIN)
                .contentType("application/x-www-form-urlencoded")
                .formParam("challengeId", challengeId)
                .formParam("code", code)
                .when()
                .post(ORIGIN + "/login/totp");
    }

    private String loginAndSession() {
        return loginAndSession(AdminUiTestProfile.ADMIN_LOGIN, AdminUiTestProfile.ADMIN_PASSWORD);
    }

    private String loginAndSession(String login, String password) {
        Response response = postLogin(login, password);
        response.then().statusCode(303);
        String session = sessionFromCookie(response.getHeader("Set-Cookie"));
        assertNotNull(session);
        return session;
    }

    private Response getPage(String path, String sessionId) {
        return given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .when()
                .get(ORIGIN + path);
    }

    private Response htmxPost(String sessionId, String csrf, String path, Map<String, String> form) {
        var request = given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", ORIGIN)
                .header("HX-Request", "true")
                .contentType("application/x-www-form-urlencoded")
                .formParam("csrf", csrf);
        form.forEach(request::formParam);
        return request.when().post(ORIGIN + path);
    }

    private static String sessionFromCookie(String setCookie) {
        if (setCookie == null) {
            return null;
        }
        Matcher matcher = SESSION_COOKIE.matcher(setCookie);
        return matcher.find() ? matcher.group(1) : null;
    }

    private static String csrfFrom(String html) {
        Matcher matcher = CSRF_INPUT.matcher(html);
        return matcher.find() ? matcher.group(1) : null;
    }

    private Response htmxDelete(String sessionId, String csrf, String path) {
        return given()
                .redirects().follow(false)
                .header("Cookie", COOKIE_HEADER + sessionId)
                .header("Origin", ORIGIN)
                .header("HX-Request", "true")
                .header("X-CSRF-Token", csrf)
                .when()
                .delete(ORIGIN + path);
    }

    private String principalIdByLogin(String login) {
        return scalarString("SELECT id::text FROM keymaster.principal WHERE login = $1", login);
    }

    private String scalarString(String sql, Object... parameters) {
        return pool.preparedQuery(sql)
                .execute(io.vertx.mutiny.sqlclient.Tuple.from(parameters))
                .map(rows -> rows.iterator().next().getString(0))
                .await().atMost(TIMEOUT);
    }

    private void cleanupPrincipal(UUID id) {
        pool.preparedQuery("DELETE FROM keymaster.principal WHERE id = $1")
                .execute(io.vertx.mutiny.sqlclient.Tuple.of(id))
                .await().atMost(TIMEOUT);
    }

    private static boolean containsBytes(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || haystack.length < needle.length) {
            return false;
        }
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static String extractDisplayedSecret(String html) {
        Matcher matcher = Pattern.compile("<code>([^<]+)</code>").matcher(html);
        return matcher.find() ? matcher.group(1) : null;
    }
}

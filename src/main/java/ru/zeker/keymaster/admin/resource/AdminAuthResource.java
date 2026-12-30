package ru.zeker.keymaster.admin.resource;

import io.smallrye.mutiny.Uni;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.admin.http.AdminHttp;
import ru.zeker.keymaster.admin.i18n.AdminI18n;
import ru.zeker.keymaster.admin.service.AdminSessionService;
import ru.zeker.keymaster.admin.view.AdminError;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.util.Secrets;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

@Slf4j
@ApplicationScoped
public class AdminAuthResource {

    private final AdminSessionService sessions;
    private final AdminHttp http;
    private final AdminI18n i18n;
    private final Clock clock;

    public AdminAuthResource(AdminSessionService sessions, AdminHttp http, AdminI18n i18n, Clock clock) {
        this.sessions = sessions;
        this.http = http;
        this.i18n = i18n;
        this.clock = clock;
    }

    public void language(RoutingContext ctx) {
        String language = AdminI18n.normalizeLanguage(ctx.request().getParam("lang"));
        String target = safeReturnPath(ctx.request().getParam("return"));
        ctx.response().putHeader("Set-Cookie", i18n.languageCookie(language));
        http.redirect(ctx, target, 303);
    }

    private static String safeReturnPath(String raw) {
        if (raw == null || raw.isBlank()) {
            return "/admin";
        }
        String value = raw.trim();
        if (!value.startsWith("/") || value.startsWith("//")
                || value.indexOf('\\') >= 0
                || value.chars().anyMatch(ch -> ch < 0x20 || ch == 0x7f)) {
            return "/admin";
        }
        try {
            URI uri = URI.create(value);
            if (uri.getScheme() != null || uri.getHost() != null) {
                return "/admin";
            }
            return value;
        } catch (IllegalArgumentException e) {
            return "/admin";
        }
    }

    public void root(RoutingContext ctx) {
        String raw = http.sessionCookie(ctx);
        if (raw == null) {
            http.redirect(ctx, "/login", 302);
            return;
        }
        http.execute(ctx, sessions.isLocallyActive(raw)
                .flatMap(active -> {
                    http.redirect(ctx, active ? "/admin" : "/login", 302);
                    return Uni.createFrom().voidItem();
                }));
    }

    public void loginPage(RoutingContext ctx) {
        String raw = http.sessionCookie(ctx);
        boolean passwordChanged = "1".equals(ctx.request().getParam("passwordChanged"));
        boolean totpDisabled = "1".equals(ctx.request().getParam("totpDisabled"));
        if (raw == null) {
            http.execute(ctx, renderLogin(ctx, 200, null, null, passwordChanged, totpDisabled));
            return;
        }
        http.execute(ctx, sessions.isLocallyActive(raw)
                .flatMap(active -> {
                    if (active) {
                        http.redirect(ctx, "/admin", 302);
                        return Uni.createFrom().voidItem();
                    }
                    return renderLogin(ctx, 200, null, null, passwordChanged, totpDisabled);
                }));
    }

    public void loginSubmit(RoutingContext ctx) {
        if (!http.validateSameOrigin(ctx)) {
            log.warn("Admin UI login rejected: invalid origin");
            http.execute(ctx, renderLogin(ctx, 403, http.message(ctx, "login.error.invalidOrigin"), null, false, false));
            return;
        }

        String login = ctx.request().getFormAttribute("login");
        String password = ctx.request().getFormAttribute("password");
        if (login == null || login.isBlank() || password == null || password.isEmpty()) {
            if (password != null && !password.isEmpty()) {
                Secrets.wipe(password.toCharArray());
            }
            http.execute(ctx, renderLogin(ctx, 400, http.message(ctx, "login.error.credentialsRequired"), login, false, false));
            return;
        }

        if (login.length() > 128 || password.length() > 256) {
            Secrets.wipe(password.toCharArray());
            http.execute(ctx, renderLogin(ctx, 400, http.message(ctx, "login.error.invalidCredentials"), null, false, false));
            return;
        }

        LoginRequest request = new LoginRequest(login, password.toCharArray());
        sessions.login(request, http.requestIp(ctx), http.requestId(ctx))
                .subscribe().with(
                        result -> onLoginResult(ctx, result),
                        failure -> onLoginFailure(ctx, failure, login)
                );
    }

    public void totpPage(RoutingContext ctx) {
        String raw = http.sessionCookie(ctx);
        if (raw == null) {
            http.redirect(ctx, "/login", 302);
            return;
        }
        http.execute(ctx, sessions.isLocallyActive(raw)
                .flatMap(active -> {
                    http.redirect(ctx, active ? "/admin" : "/login", 302);
                    return Uni.createFrom().voidItem();
                }));
    }

    public void totpSubmit(RoutingContext ctx) {
        String challengeId = ctx.request().getFormAttribute("challengeId");
        if (!http.validateSameOrigin(ctx)) {
            log.warn("Admin UI TOTP verification rejected: invalid origin");
            if (challengeId == null || challengeId.isBlank()) {
                http.execute(ctx, renderLogin(ctx, 403, http.message(ctx, "login.error.invalidOrigin"), null, false, false));
            } else {
                http.execute(ctx, renderTotp(ctx, 403, http.message(ctx, "login.error.invalidOrigin"), challengeId));
            }
            return;
        }

        if (challengeId == null || challengeId.isBlank()) {
            http.execute(ctx, renderLogin(ctx, 400, http.message(ctx, "login.error.invalidChallenge"), null, false, false));
            return;
        }

        String code = ctx.request().getFormAttribute("code");
        if (code == null || code.isBlank() || code.length() > 128) {
            http.execute(ctx, renderTotp(ctx, 400, http.message(ctx, "loginTotp.error.codeRequired"), challengeId));
            return;
        }

        sessions.completeTotp(challengeId.trim(), code.trim(), http.requestIp(ctx), http.requestId(ctx))
                .subscribe().with(
                        created -> onLoginSuccess(ctx, created),
                        failure -> onTotpFailure(ctx, failure, challengeId)
                );
    }

    private void onLoginResult(RoutingContext ctx, AdminSessionService.LoginResult result) {
        switch (result) {
            case AdminSessionService.LoginResult.Session session -> onLoginSuccess(ctx, session.created());
            case AdminSessionService.LoginResult.TotpChallenge challenge ->
                    http.execute(ctx, renderTotp(ctx, 200, null, challenge.challengeId()));
        }
    }

    private void onLoginSuccess(RoutingContext ctx, AdminSessionService.CreatedSession created) {
        long maxAge = Math.max(1, Duration.between(clock.instant(), created.session().expiresAt()).toSeconds());
        ctx.response().putHeader("Set-Cookie", http.setSessionCookie(created.rawSessionId(), maxAge));
        log.info("Admin UI login succeeded: userId={}", created.session().userId());
        if (http.isHtmx(ctx)) {
            http.htmxRedirect(ctx, "/admin");
        } else {
            http.redirect(ctx, "/admin", 303);
        }
    }

    private void onLoginFailure(RoutingContext ctx, Throwable failure, String login) {
        AdminError error = AdminError.from(failure);
        int status = error.status();
        String message = switch (status) {
            case 401 -> http.message(ctx, "login.error.invalidCredentials");
            case 403 -> http.message(ctx, "login.error.adminRequired");
            case 429 -> http.message(ctx, "login.error.tooManyAttempts");
            default -> error.message();
        };
        if (status >= 500) {
            log.error("Admin UI login failed: status={}", status, failure);
        } else {
            log.warn("Admin UI login denied: status={}", status);
        }
        applyRetryAfter(ctx, error);
        http.execute(ctx, renderLogin(ctx, status, message, login, false, false));
    }

    private void onTotpFailure(RoutingContext ctx, Throwable failure, String challengeId) {
        AdminError error = AdminError.from(failure);
        int status = error.status();

        if (failure instanceof KeyMasterException keyMaster
                && keyMaster.hasCode(ErrorCode.INVALID_LOGIN_CHALLENGE)) {
            log.warn("Admin UI TOTP challenge rejected: status={}", status);
            http.execute(ctx, renderLogin(
                    ctx,
                    status,
                    http.message(ctx, "login.error.invalidChallenge"),
                    null,
                    false,
                    false
            ));
            return;
        }

        if (status == 403) {
            log.warn("Admin UI TOTP login denied: status={}", status);
            http.execute(ctx, renderLogin(
                    ctx,
                    status,
                    http.message(ctx, "login.error.adminRequired"),
                    null,
                    false,
                    false
            ));
            return;
        }

        String message;
        if (failure instanceof KeyMasterException keyMaster
                && keyMaster.hasCode(ErrorCode.INVALID_TOTP_CODE)) {
            message = http.message(ctx, "loginTotp.error.invalidCode");
        } else if (status == 429) {
            message = http.message(ctx, "login.error.tooManyAttempts");
        } else {
            message = error.message();
        }

        if (status >= 500) {
            log.error("Admin UI TOTP verification failed: status={}", status, failure);
        } else {
            log.warn("Admin UI TOTP verification denied: status={}", status);
        }
        applyRetryAfter(ctx, error);
        http.execute(ctx, renderTotp(ctx, status, message, challengeId));
    }

    private static void applyRetryAfter(RoutingContext ctx, AdminError error) {
        if (error.retryAfterSeconds() != null) {
            ctx.response().putHeader("Retry-After", Long.toString(error.retryAfterSeconds()));
        }
    }

    private Uni<Void> renderTotp(
            RoutingContext ctx,
            int status,
            String error,
            String challengeId
    ) {
        ctx.response().setStatusCode(status);
        Map<String, Object> data = new HashMap<>();
        data.put("pageTitle", http.message(ctx, "loginTotp.pageTitle"));
        data.put("hasError", error != null);
        data.put("error", error == null ? "" : error);
        data.put("challengeId", challengeId == null ? "" : challengeId);
        return http.renderPage(ctx, "admin/login-totp", data);
    }

    private Uni<Void> renderLogin(
            RoutingContext ctx,
            int status,
            String error,
            String login,
            boolean passwordChanged,
            boolean totpDisabled
    ) {
        ctx.response().setStatusCode(status);
        Map<String, Object> data = new HashMap<>();
        data.put("pageTitle", http.message(ctx, "login.title"));
        data.put("hasError", error != null);
        data.put("error", error == null ? "" : error);
        data.put("passwordChanged", passwordChanged);
        data.put("totpDisabled", totpDisabled);
        data.put("login", login == null ? "" : login);
        return http.renderPage(ctx, "admin/login", data);
    }

    public void logout(RoutingContext ctx) {
        String raw = http.sessionCookie(ctx);
        if (raw == null) {
            ctx.response().putHeader("Set-Cookie", http.clearSessionCookie());
            redirectAfterLogout(ctx);
            return;
        }

        sessions.logout(raw)
                .onFailure().recoverWithUni(failure -> {
                    log.warn("Admin UI logout cleanup failed: path={}", ctx.normalizedPath());
                    return Uni.createFrom().voidItem();
                })
                .subscribe().with(
                        ignored -> {
                            ctx.response().putHeader("Set-Cookie", http.clearSessionCookie());
                            redirectAfterLogout(ctx);
                        },
                        failure -> {
                            ctx.response().putHeader("Set-Cookie", http.clearSessionCookie());
                            redirectAfterLogout(ctx);
                        }
                );
    }

    private void redirectAfterLogout(RoutingContext ctx) {
        if (http.isHtmx(ctx)) {
            http.htmxRedirect(ctx, "/login");
        } else {
            http.redirect(ctx, "/login", 303);
        }
    }
}

package ru.zeker.keymaster.admin.resource;

import io.smallrye.mutiny.Uni;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.admin.http.AdminHttp;
import ru.zeker.keymaster.admin.service.AdminSessionService;
import ru.zeker.keymaster.admin.view.AdminError;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

@Slf4j
@ApplicationScoped
public class AdminAuthResource {

    private final AdminSessionService sessions;
    private final AdminHttp http;
    private final Clock clock;

    public AdminAuthResource(AdminSessionService sessions, AdminHttp http, Clock clock) {
        this.sessions = sessions;
        this.http = http;
        this.clock = clock;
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
        if (raw == null) {
            http.execute(ctx, renderLogin(ctx, 200, null, null, passwordChanged));
            return;
        }
        http.execute(ctx, sessions.isLocallyActive(raw)
                .flatMap(active -> {
                    if (active) {
                        http.redirect(ctx, "/admin", 302);
                        return Uni.createFrom().voidItem();
                    }
                    return renderLogin(ctx, 200, null, null, passwordChanged);
                }));
    }

    public void loginSubmit(RoutingContext ctx) {
        if (!http.validateSameOrigin(ctx)) {
            log.warn("Admin UI login rejected: invalid origin");
            http.execute(ctx, renderLogin(ctx, 403, "Invalid request origin", null, false));
            return;
        }

        String login = ctx.request().getFormAttribute("login");
        String password = ctx.request().getFormAttribute("password");
        if (login == null || login.isBlank() || password == null || password.isEmpty()) {
            if (password != null && !password.isEmpty()) {
                Secrets.wipe(password.toCharArray());
            }
            http.execute(ctx, renderLogin(ctx, 400, "Enter your login and password", login, false));
            return;
        }

        if (login.length() > 128 || password.length() > 256) {
            Secrets.wipe(password.toCharArray());
            http.execute(ctx, renderLogin(ctx, 400, "Invalid login or password", null, false));
            return;
        }

        LoginRequest request = new LoginRequest(login, password.toCharArray());
        sessions.login(request, http.requestIp(ctx), http.requestId(ctx))
                .subscribe().with(
                        created -> onLoginSuccess(ctx, created),
                        failure -> onLoginFailure(ctx, failure, login)
                );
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
            case 403 -> "Administrator role is required to access the admin console";
            case 429 -> "Too many login attempts. Try again later.";
            default -> error.message();
        };
        if (status >= 500) {
            log.error("Admin UI login failed: status={}", status, failure);
        } else {
            log.warn("Admin UI login denied: status={}", status);
        }
        if (error.retryAfterSeconds() != null) {
            ctx.response().putHeader("Retry-After", Long.toString(error.retryAfterSeconds()));
        }
        http.execute(ctx, renderLogin(ctx, status, message, login, false));
    }

    private Uni<Void> renderLogin(
            RoutingContext ctx,
            int status,
            String error,
            String login,
            boolean passwordChanged
    ) {
        ctx.response().setStatusCode(status);
        Map<String, Object> data = new HashMap<>();
        data.put("pageTitle", "Sign in");
        data.put("hasError", error != null);
        data.put("error", error == null ? "" : error);
        data.put("passwordChanged", passwordChanged);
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

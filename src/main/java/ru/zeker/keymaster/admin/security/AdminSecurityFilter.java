package ru.zeker.keymaster.admin.security;

import io.vertx.core.Handler;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.admin.http.AdminHttp;
import ru.zeker.keymaster.admin.service.AdminRequestContext;
import ru.zeker.keymaster.admin.service.AdminSessionService;
import ru.zeker.keymaster.admin.session.AdminAuthenticationException;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.view.AdminError;

import java.util.UUID;

@Slf4j
@ApplicationScoped
public class AdminSecurityFilter implements Handler<RoutingContext> {

    private final AdminSessionService sessions;
    private final AdminHttp http;

    public AdminSecurityFilter(AdminSessionService sessions, AdminHttp http) {
        this.sessions = sessions;
        this.http = http;
    }

    @Override
    public void handle(RoutingContext ctx) {
        String path = ctx.normalizedPath();
        String requestId = UUID.randomUUID().toString();
        ctx.put(AdminHttp.ATTR_REQUEST_ID, requestId);

        if (isPublic(path)) {
            ctx.next();
            return;
        }

        String rawSessionId = http.sessionCookie(ctx);
        if (rawSessionId == null) {
            unauthenticated(ctx);
            return;
        }

        String clientIp = http.requestIp(ctx);
        sessions.authenticate(rawSessionId, requestId, clientIp)
                .subscribe().with(admin -> onAuthenticated(ctx, admin), failure -> onAuthFailure(ctx, failure));
    }

    private void onAuthenticated(RoutingContext ctx, AdminRequestContext admin) {
        AdminSession session = admin.session();
        if (http.isMutation(ctx.request().method())) {
            if (!http.validateSameOrigin(ctx)) {
                reject(ctx, 403, http.message(ctx, "common.invalidOrigin"));
                return;
            }
            if (!http.validCsrf(ctx, session)) {
                reject(ctx, 403, http.message(ctx, "common.invalidCsrf"));
                return;
            }
        }

        ctx.put(AdminHttp.ATTR_SESSION, session);
        ctx.put(AdminHttp.ATTR_CONTEXT, admin);
        ctx.next();
    }

    private void onAuthFailure(RoutingContext ctx, Throwable failure) {
        if (failure instanceof AdminAuthenticationException) {
            unauthenticated(ctx);
            return;
        }
        AdminError error = AdminError.from(failure);
        if (error.status() >= 500) {
            log.error("Admin UI authentication failed: path={}", ctx.normalizedPath(), failure);
        }
        if (http.isHtmx(ctx)) {
            http.jsonError(ctx, error);
        } else {
            http.execute(ctx, http.renderError(ctx, error.status(), error.message()));
        }
    }

    private void unauthenticated(RoutingContext ctx) {
        String path = ctx.normalizedPath();
        if ("/logout".equals(path) && http.isMutation(ctx.request().method())) {
            ctx.response().putHeader("Set-Cookie", http.clearSessionCookie());
            if (http.isHtmx(ctx)) {
                http.htmxRedirect(ctx, "/login");
            } else {
                http.redirect(ctx, "/login", 303);
            }
            return;
        }
        http.handleAuthenticationFailure(ctx);
    }

    private void reject(RoutingContext ctx, int status, String message) {
        AdminError error = new AdminError(status, message, null);
        if (http.isHtmx(ctx)) {
            http.json(ctx, status, error);
        } else {
            http.text(ctx, status, message);
        }
    }

    private static boolean isPublic(String path) {
        return "/".equals(path)
                || "/login".equals(path)
                || "/login/totp".equals(path)
                || "/language".equals(path);
    }
}

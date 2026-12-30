package ru.zeker.keymaster.admin.http;

import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.vertx.VertxContextSupport;
import io.quarkus.vertx.core.runtime.context.VertxContextSafetyToggle;
import io.smallrye.mutiny.Uni;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.handler.BodyHandler;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.admin.resource.AdminActionResource;
import ru.zeker.keymaster.admin.resource.AdminAuthResource;
import ru.zeker.keymaster.admin.resource.AdminPageResource;
import ru.zeker.keymaster.admin.security.AdminSecurityFilter;
import ru.zeker.keymaster.admin.view.AdminError;
import ru.zeker.keymaster.config.AdminUiConfig;

import java.net.InetAddress;
import java.time.Duration;

@Slf4j
@ApplicationScoped
public class AdminHttpServer {

    private static final String CSP = "default-src 'self'; "
            + "script-src 'self'; "
            + "style-src 'self'; "
            + "img-src 'self' data:; "
            + "font-src 'self'; "
            + "connect-src 'self'; "
            + "object-src 'none'; "
            + "base-uri 'none'; "
            + "frame-ancestors 'none'; "
            + "form-action 'self'";

    private final Vertx vertx;
    private final AdminUiConfig config;
    private final AdminHttp http;
    private final AdminAssetsHandler assets;
    private final AdminSecurityFilter security;
    private final AdminAuthResource auth;
    private final AdminPageResource pages;
    private final AdminActionResource actions;

    private volatile HttpServer server;

    public AdminHttpServer(
            Vertx vertx,
            AdminUiConfig config,
            AdminHttp http,
            AdminAssetsHandler assets,
            AdminSecurityFilter security,
            AdminAuthResource auth,
            AdminPageResource pages,
            AdminActionResource actions
    ) {
        this.vertx = vertx;
        this.config = config;
        this.http = http;
        this.assets = assets;
        this.security = security;
        this.auth = auth;
        this.pages = pages;
        this.actions = actions;
    }

    void start(@Observes StartupEvent event) {
        if (!config.enabled()) {
            log.info("Admin UI is disabled (keymaster.admin-ui.enabled=false)");
            return;
        }

        ensureLoopbackBind();
        Router router = buildRouter();
        HttpServerOptions options = new HttpServerOptions()
                .setHost(config.host())
                .setPort(config.port())
                .setCompressionSupported(true)
                .setDecompressionSupported(false);
        HttpServer created = vertx.createHttpServer(options).requestHandler(router);

        try {
            VertxContextSupport.subscribeAndAwait(() ->
                    Uni.createFrom().completionStage(created.listen(config.port(), config.host()).toCompletionStage())
                            .replaceWithVoid()
                            .ifNoItem().after(Duration.ofSeconds(30)).fail());
            server = created;
            log.info("Admin UI listening on http://{}:{}", config.host(), config.port());
        } catch (Throwable failure) {
            try {
                created.close();
            } catch (RuntimeException ignored) {
                // best effort
            }
            throw new IllegalStateException(
                    "Failed to start Admin UI on " + config.host() + ":" + config.port(), failure);
        }
    }

    void stop(@Observes ShutdownEvent event) {
        HttpServer current = server;
        if (current == null) {
            return;
        }
        server = null;
        try {
            VertxContextSupport.subscribeAndAwait(() ->
                    Uni.createFrom().completionStage(current.close().toCompletionStage()).replaceWithVoid());
            log.info("Admin UI listener stopped");
        } catch (Throwable failure) {
            log.warn("Admin UI listener shutdown failed", failure);
        }
    }

    private void ensureLoopbackBind() {
        try {
            for (InetAddress address : InetAddress.getAllByName(config.host())) {
                if (!address.isLoopbackAddress()) {
                    throw new IllegalStateException(
                            "Admin UI must bind to a loopback address, configured host resolves to " + address.getHostAddress());
                }
            }
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Invalid Admin UI bind host: " + config.host(), e);
        }
    }

    private Router buildRouter() {
        Router router = Router.router(vertx);

        router.route().handler(ctx -> {
            VertxContextSafetyToggle.setCurrentContextSafe(true);
            ctx.response().putHeader("Content-Security-Policy", CSP);
            ctx.response().putHeader("X-Frame-Options", "DENY");
            ctx.response().putHeader("X-Content-Type-Options", "nosniff");
            ctx.response().putHeader("Referrer-Policy", "same-origin");
            ctx.response().putHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
            ctx.response().putHeader("Cache-Control", "no-store");
            ctx.response().putHeader("Pragma", "no-cache");
            ctx.next();
        });

        router.route().handler(BodyHandler.create()
                .setBodyLimit(64L * 1024L)
                .setHandleFileUploads(false)
                .setMergeFormAttributes(false));

        router.route("/admin/assets/*").handler(assets);
        router.get("/favicon.ico").handler(ctx -> http.redirect(ctx, "/admin/assets/images/favicon.svg", 302));

        router.route().handler(security);

        router.get("/").handler(auth::root);
        router.get("/language").handler(auth::language);
        router.get("/login").handler(auth::loginPage);
        router.post("/login").handler(auth::loginSubmit);
        router.get("/login/totp").handler(auth::totpPage);
        router.post("/login/totp").handler(auth::totpSubmit);
        router.post("/logout").handler(auth::logout);

        router.get("/admin").handler(pages::dashboard);
        router.get("/admin/users").handler(pages::usersPage);
        router.get("/admin/users/content").handler(pages::usersContent);
        router.get("/admin/clients").handler(pages::clientsPage);
        router.get("/admin/clients/content").handler(pages::clientsContent);
        router.get("/admin/principals/:id").handler(pages::principalPage);
        router.get("/admin/security").handler(pages::securityPage);
        router.get("/admin/roles").handler(pages::rolesPage);
        router.get("/admin/rules").handler(pages::rulesPage);
        router.get("/admin/rules/content").handler(pages::rulesContent);
        router.get("/admin/keys").handler(pages::keysPage);
        router.get("/admin/audit").handler(pages::auditPage);
        router.get("/admin/audit/content").handler(pages::auditContent);

        router.post("/admin/users").handler(actions::createUser);
        router.post("/admin/principals/:id/roles/assign").handler(actions::assignRole);
        router.post("/admin/principals/:id/roles/revoke").handler(actions::revokeRole);
        router.post("/admin/principals/:id/disable").handler(actions::disablePrincipal);
        router.post("/admin/principals/:id/enable").handler(actions::enablePrincipal);
        router.post("/admin/principals/:id/reset-password").handler(actions::resetPassword);
        router.post("/admin/principals/:id/reset-totp").handler(actions::resetTotp);
        router.post("/admin/change-password").handler(actions::changeOwnPassword);
        router.post("/admin/security/totp/setup").handler(actions::setupOwnTotp);
        router.post("/admin/security/totp/confirm").handler(actions::confirmOwnTotp);
        router.post("/admin/security/totp/disable").handler(actions::disableOwnTotp);

        router.post("/admin/clients").handler(actions::createClient);
        router.post("/admin/clients/:id/rotate-secret").handler(actions::rotateClientSecret);

        router.post("/admin/roles").handler(actions::createRole);
        router.post("/admin/delegations").handler(actions::addDelegation);
        router.post("/admin/delegations/delete").handler(actions::removeDelegation);

        router.post("/admin/rules/role").handler(actions::addRoleRule);
        router.delete("/admin/rules/role/:role/:ruleId").handler(actions::deleteRoleRule);
        router.post("/admin/rules/public").handler(actions::addPublicRule);
        router.delete("/admin/rules/public/:ruleId").handler(actions::deletePublicRule);

        router.post("/admin/keys").handler(actions::createSigningKey);
        router.post("/admin/keys/:kid/revoke").handler(actions::revokeSigningKey);

        router.route().failureHandler(ctx -> {
            if (ctx.response().ended()) {
                return;
            }
            Throwable failure = ctx.failure();
            int status = ctx.statusCode() > 0 ? ctx.statusCode() : 500;
            if (status >= 500) {
                log.error("Admin UI routing failure: path={}", ctx.normalizedPath(), failure);
            }
            String message = http.message(ctx, status == 413 ? "common.requestTooLarge" : "common.requestFailed");
            if (http.isHtmx(ctx)) {
                http.json(ctx, status, new AdminError(status, message, null));
            } else {
                http.text(ctx, status, message);
            }
        });

        router.route().handler(ctx -> {
            if (!ctx.response().ended()) {
                http.text(ctx, 404, http.message(ctx, "common.notFound"));
            }
        });

        return router;
    }
}

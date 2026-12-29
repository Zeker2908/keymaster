package ru.zeker.keymaster.admin.http;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.qute.Engine;
import io.quarkus.qute.Template;
import io.quarkus.qute.TemplateInstance;
import io.smallrye.mutiny.Uni;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.http.HttpServerResponse;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import ru.zeker.keymaster.admin.i18n.AdminI18n;
import ru.zeker.keymaster.admin.service.AdminRequestContext;
import ru.zeker.keymaster.admin.session.AdminAuthenticationException;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.admin.view.AdminError;
import ru.zeker.keymaster.admin.view.FlashMessage;
import ru.zeker.keymaster.config.AdminUiConfig;
import ru.zeker.keymaster.exception.KeyMasterException;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Slf4j
@ApplicationScoped
public class AdminHttp {

    public static final String ATTR_SESSION = "keymaster.admin.session";
    public static final String ATTR_CONTEXT = "keymaster.admin.context";
    public static final String ATTR_REQUEST_ID = "keymaster.admin.requestId";

    private final Engine engine;
    private final ObjectMapper objectMapper;
    private final AdminSessionStore sessions;
    private final AdminUiConfig config;
    private final AdminI18n i18n;
    private final String appVersion;

    public AdminHttp(
            Engine engine,
            ObjectMapper objectMapper,
            AdminSessionStore sessions,
            AdminUiConfig config,
            AdminI18n i18n,
            @ConfigProperty(name = "quarkus.application.version")
            String appVersion
    ) {
        this.engine = engine;
        this.objectMapper = objectMapper;
        this.sessions = sessions;
        this.config = config;
        this.i18n = i18n;
        this.appVersion = appVersion;
    }

    public Uni<Void> renderPage(RoutingContext ctx, String template, Map<String, Object> data) {
        AdminSession session = session(ctx);
        if (session == null) {
            putFlash(data, null);
            return render(ctx, template, enrich(ctx, data));
        }
        return sessions.consumeFlash(session.sessionIdHash())
                .onFailure().recoverWithItem(failure -> {
                    log.warn("Admin UI flash message could not be consumed");
                    return Optional.<FlashMessage>empty();
                })
                .flatMap(flash -> {
                    putFlash(data, flash.orElse(null));
                    return render(ctx, template, enrich(ctx, data));
                });
    }

    private static void putFlash(Map<String, Object> data, FlashMessage flash) {
        data.put("hasFlash", flash != null);
        data.put("flashType", flash == null ? "" : flash.type());
        data.put("flashMessage", flash == null ? "" : flash.message());
    }

    public Uni<Void> renderFragment(RoutingContext ctx, String template, Map<String, Object> data) {
        return render(ctx, template, enrich(ctx, data));
    }

    private Map<String, Object> enrich(RoutingContext ctx, Map<String, Object> data) {
        AdminSession session = session(ctx);
        String language = i18n.resolveLanguage(ctx);
        AdminI18n.Translator translator = i18n.translator(language);
        data.putIfAbsent("csrfToken", session == null ? "" : session.csrfToken());
        data.putIfAbsent("currentAdmin", session == null ? "" : session.login());
        data.putIfAbsent("currentUserId", session == null ? "" : session.userId().toString());
        data.putIfAbsent("currentRoles", session == null ? java.util.List.of() : session.roles());
        data.putIfAbsent("currentPath", safeCurrentPath(ctx));
        data.putIfAbsent("requestId", requestId(ctx));
        data.putIfAbsent("appVersion", appVersion);
        data.putIfAbsent("lang", language);
        data.putIfAbsent("language", language);
        data.putIfAbsent("t", translator);
        if (data.containsKey("pageTitleKey")) {
            data.put("pageTitle", translator.get(String.valueOf(data.get("pageTitleKey"))));
        }
        if (data.containsKey("pageSubtitleKey")) {
            data.put("pageSubtitle", translator.get(String.valueOf(data.get("pageSubtitleKey"))));
        }
        return data;
    }

    public AdminI18n.Translator translator(RoutingContext ctx) {
        return i18n.translator(ctx);
    }

    public String message(RoutingContext ctx, String key) {
        return translator(ctx).get(key);
    }

    private Uni<Void> render(RoutingContext ctx, String templateId, Map<String, Object> data) {
        Template template;
        try {
            template = engine.getTemplate(templateId);
        } catch (RuntimeException e) {
            log.error("Admin UI template not found or invalid: {}", templateId, e);
            return Uni.createFrom().failure(e);
        }

        TemplateInstance instance = template.instance();
        for (Map.Entry<String, Object> entry : data.entrySet()) {
            if (entry.getValue() != null) {
                instance.data(entry.getKey(), entry.getValue());
            }
        }

        return Uni.createFrom().completionStage(instance.renderAsync())
                .flatMap(html -> {
                    HttpServerResponse response = ctx.response();
                    response.putHeader("Content-Type", "text/html; charset=UTF-8");
                    response.end(html);
                    return Uni.createFrom().voidItem();
                });
    }

    public void json(RoutingContext ctx, int status, Object body) {
        byte[] payload;
        try {
            payload = objectMapper.writeValueAsBytes(body);
        } catch (JsonProcessingException e) {
            payload = "{\"status\":500,\"message\":\"Internal server error\"}".getBytes(StandardCharsets.UTF_8);
            status = 500;
        }
        HttpServerResponse response = ctx.response();
        response.setStatusCode(status);
        response.putHeader("Content-Type", "application/json; charset=UTF-8");
        response.end(io.vertx.core.buffer.Buffer.buffer(payload));
    }

    public void text(RoutingContext ctx, int status, String body) {
        ctx.response().setStatusCode(status);
        ctx.response().putHeader("Content-Type", "text/plain; charset=UTF-8");
        ctx.response().end(body);
    }

    public void redirect(RoutingContext ctx, String location, int status) {
        ctx.response().setStatusCode(status);
        ctx.response().putHeader("Location", location);
        ctx.response().end();
    }

    public void htmxRedirect(RoutingContext ctx, String location) {
        ctx.response().setStatusCode(200);
        ctx.response().putHeader("HX-Redirect", location);
        ctx.response().end();
    }

    public Uni<Void> mutationSuccess(RoutingContext ctx, String messageKey, String fallback) {
        AdminSession session = session(ctx);
        String message = translator(ctx).get(messageKey);
        Uni<Boolean> saveFlash = session == null
                ? Uni.createFrom().item(false)
                : sessions.setFlash(session.sessionIdHash(), FlashMessage.success(message))
                        .onFailure().recoverWithItem(failure -> {
                            log.warn("Admin UI flash message could not be stored");
                            return false;
                        });
        return saveFlash.chain(ignored -> {
            if (isHtmx(ctx)) {
                ctx.response().setStatusCode(200);
                ctx.response().putHeader("HX-Refresh", "true");
                ctx.response().end();
            } else {
                redirect(ctx, refererPath(ctx, fallback), 303);
            }
            return Uni.createFrom().voidItem();
        });
    }

    public Uni<Void> mutationFailure(RoutingContext ctx, Throwable failure, String fallback) {
        if (failure instanceof AdminAuthenticationException || isAuthenticationFailure(failure)) {
            return handleAuthenticationFailure(ctx);
        }
        AdminError error = AdminError.from(failure);
        logFailure(ctx, failure, error);
        if (isHtmx(ctx)) {
            jsonError(ctx, error);
            return Uni.createFrom().voidItem();
        }
        AdminSession session = session(ctx);
        if (session != null) {
            return sessions.setFlash(session.sessionIdHash(), FlashMessage.error(error.message()))
                    .onFailure().recoverWithItem(storeFailure -> {
                        log.warn("Admin UI flash message could not be stored");
                        return false;
                    })
                    .chain(ignored -> {
                        redirect(ctx, refererPath(ctx, fallback), 303);
                        return Uni.createFrom().voidItem();
                    });
        }
        return renderError(ctx, error.status(), error.message());
    }

    public Uni<Void> pageFailure(RoutingContext ctx, Throwable failure) {
        if (failure instanceof AdminAuthenticationException || isAuthenticationFailure(failure)) {
            return handleAuthenticationFailure(ctx);
        }
        AdminError error = AdminError.from(failure);
        logFailure(ctx, failure, error);
        if (isHtmx(ctx)) {
            jsonError(ctx, error);
            return Uni.createFrom().voidItem();
        }
        return renderError(ctx, error.status(), error.message());
    }

    public Uni<Void> handleAuthenticationFailure(RoutingContext ctx) {
        ctx.response().putHeader("Set-Cookie", clearSessionCookie());
        if (isHtmx(ctx)) {
            htmxRedirect(ctx, "/login");
        } else {
            redirect(ctx, "/login", 303);
        }
        return Uni.createFrom().voidItem();
    }

    public Uni<Void> renderError(RoutingContext ctx, int status, String message) {
        ctx.response().setStatusCode(status);
        Map<String, Object> data = new java.util.HashMap<>();
        data.put("active", "");
        data.put("errorStatus", status);
        data.put("errorMessage", message);
        try {
            return render(ctx, "admin/error", enrich(ctx, data));
        } catch (RuntimeException e) {
            text(ctx, status, message);
            return Uni.createFrom().voidItem();
        }
    }

    public void jsonError(RoutingContext ctx, AdminError error) {
        if (error.retryAfterSeconds() != null) {
            ctx.response().putHeader("Retry-After", Long.toString(error.retryAfterSeconds()));
        }
        json(ctx, error.status(), error);
    }

    public void execute(RoutingContext ctx, Uni<Void> action) {
        action.subscribe().with(
                ignored -> {
                    if (!ctx.response().ended()) {
                        ctx.response().end();
                    }
                },
                failure -> {
                    if (ctx.response().ended()) {
                        log.debug("Admin UI failure after response was sent: path={}", ctx.normalizedPath());
                        return;
                    }
                    pageFailure(ctx, failure).subscribe().with(
                            ignored -> {
                                if (!ctx.response().ended()) {
                                    ctx.response().end();
                                }
                            },
                            fallbackFailure -> {
                                if (!ctx.response().ended()) {
                                    text(ctx, 500, "Internal server error");
                                }
                            });
                });
    }

    private void logFailure(RoutingContext ctx, Throwable failure, AdminError error) {
        if (error.status() >= 500) {
            log.error("Admin UI request failed: method={} path={}, status={}",
                    ctx.request().method(), ctx.normalizedPath(), error.status(), failure);
        } else if (failure instanceof KeyMasterException keyMaster) {
            log.debug("Admin UI operation rejected: path={}, code={}",
                    ctx.normalizedPath(), keyMaster.getCode());
        } else {
            log.debug("Admin UI operation rejected: path={}, status={}",
                    ctx.normalizedPath(), error.status());
        }
    }

    public boolean isHtmx(RoutingContext ctx) {
        return "true".equalsIgnoreCase(ctx.request().getHeader("HX-Request"));
    }

    public boolean isMutation(HttpMethod method) {
        return method == HttpMethod.POST
                || method == HttpMethod.PUT
                || method == HttpMethod.PATCH
                || method == HttpMethod.DELETE;
    }

    public boolean validateSameOrigin(RoutingContext ctx) {
        String origin = ctx.request().getHeader("Origin");
        if (origin != null) {
            return matchesOrigin(ctx, origin);
        }
        String referer = ctx.request().getHeader("Referer");
        return referer != null && matchesOrigin(ctx, referer);
    }

    private boolean matchesOrigin(RoutingContext ctx, String candidate) {
        if (candidate == null || candidate.isBlank() || "null".equalsIgnoreCase(candidate.trim())) {
            return false;
        }
        try {
            String hostHeader = ctx.request().getHeader("Host");
            if (hostHeader == null || hostHeader.isBlank()) {
                return false;
            }
            URI expected = URI.create(requestScheme(ctx) + "://" + hostHeader);
            URI provided = URI.create(candidate.trim());
            if (provided.getScheme() == null || provided.getHost() == null
                    || expected.getScheme() == null || expected.getHost() == null) {
                return false;
            }
            return expected.getScheme().equalsIgnoreCase(provided.getScheme())
                    && expected.getHost().equalsIgnoreCase(provided.getHost())
                    && effectivePort(expected) == effectivePort(provided);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String requestScheme(RoutingContext ctx) {
        String forwarded = ctx.request().getHeader("X-Forwarded-Proto");
        if (forwarded != null && !forwarded.isBlank()) {
            String first = forwarded.split(",")[0].trim().toLowerCase(Locale.ROOT);
            if ("http".equals(first) || "https".equals(first)) {
                return first;
            }
        }
        return ctx.request().scheme();
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    public boolean validCsrf(RoutingContext ctx, AdminSession session) {
        String header = ctx.request().getHeader("X-CSRF-Token");
        String form = ctx.request().getFormAttribute("csrf");
        String provided = header != null && !header.isBlank() ? header : form;
        if (provided == null || session == null || session.csrfToken() == null) {
            return false;
        }
        return java.security.MessageDigest.isEqual(
                provided.getBytes(StandardCharsets.UTF_8),
                session.csrfToken().getBytes(StandardCharsets.UTF_8)
        );
    }

    public String sessionCookie(RoutingContext ctx) {
        String header = ctx.request().getHeader("Cookie");
        if (header == null || header.isBlank()) {
            return null;
        }
        String name = config.cookieName();
        for (String part : header.split(";")) {
            int eq = part.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = part.substring(0, eq).trim();
            if (!name.equals(key)) {
                continue;
            }
            String value = part.substring(eq + 1).trim();
            if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                value = value.substring(1, value.length() - 1);
            }
            return value.isBlank() ? null : value;
        }
        return null;
    }

    public String setSessionCookie(String rawSessionId, long maxAgeSeconds) {
        return config.cookieName() + "=" + rawSessionId
                + "; Path=/; Max-Age=" + Math.max(0, maxAgeSeconds)
                + "; HttpOnly; Secure; SameSite=Strict";
    }

    public String clearSessionCookie() {
        return setSessionCookie("", 0);
    }

    public String refererPath(RoutingContext ctx, String fallback) {
        String referer = ctx.request().getHeader("Referer");
        if (referer == null || referer.isBlank()) {
            return fallback;
        }
        try {
            URI uri = URI.create(referer.trim());
            if (uri.getScheme() == null || uri.getHost() == null) {
                return fallback;
            }
            String hostHeader = ctx.request().getHeader("Host");
            URI expected = URI.create(requestScheme(ctx) + "://" + hostHeader);
            if (!expected.getScheme().equalsIgnoreCase(uri.getScheme())
                    || !expected.getHost().equalsIgnoreCase(uri.getHost())
                    || effectivePort(expected) != effectivePort(uri)) {
                return fallback;
            }
            String path = uri.getRawPath();
            if (path == null || !path.startsWith("/admin")) {
                return fallback;
            }
            return uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    public String safeCurrentPath(RoutingContext ctx) {
        String uri = ctx.request().uri();
        if (uri == null || (!uri.startsWith("/admin") && !uri.equals("/login") && !uri.startsWith("/login?"))) {
            return "/admin";
        }
        return uri;
    }

    public String requestIp(RoutingContext ctx) {
        try {
            if (ctx.request().remoteAddress() != null && ctx.request().remoteAddress().hostAddress() != null) {
                return ctx.request().remoteAddress().hostAddress();
            }
        } catch (RuntimeException ignored) {
            // fall through
        }
        return "unknown";
    }

    public String requestId(RoutingContext ctx) {
        String existing = ctx.get(ATTR_REQUEST_ID);
        if (existing != null) {
            return existing;
        }
        String created = UUID.randomUUID().toString();
        ctx.put(ATTR_REQUEST_ID, created);
        return created;
    }

    public AdminSession session(RoutingContext ctx) {
        return ctx.get(ATTR_SESSION);
    }

    public AdminRequestContext adminContext(RoutingContext ctx) {
        return ctx.get(ATTR_CONTEXT);
    }

    public Optional<UUID> parseUuid(String value) {
        if (value == null || value.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(UUID.fromString(value.trim()));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    public int parsePage(String value) {
        try {
            int parsed = value == null ? 0 : Integer.parseInt(value);
            return Math.max(0, parsed);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    public int parseSize(String value, int defaultSize) {
        try {
            int parsed = value == null ? defaultSize : Integer.parseInt(value);
            return Math.max(1, Math.min(100, parsed));
        } catch (NumberFormatException e) {
            return defaultSize;
        }
    }

    public Instant parseDayStart(String value, boolean endOfDay) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            LocalDate date = LocalDate.parse(value.trim());
            return (endOfDay ? date.plusDays(1).atStartOfDay(ZoneOffset.UTC)
                    : date.atStartOfDay(ZoneOffset.UTC)).toInstant().minusNanos(endOfDay ? 1 : 0);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    public static String encode(String value) {
        return value == null ? "" : URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    public static String query(Map<String, String> params) {
        StringBuilder builder = new StringBuilder();
        for (Map.Entry<String, String> entry : params.entrySet()) {
            if (entry.getValue() == null || entry.getValue().isBlank()) {
                continue;
            }
            if (!builder.isEmpty()) {
                builder.append('&');
            }
            builder.append(encode(entry.getKey())).append('=').append(encode(entry.getValue()));
        }
        if (!builder.isEmpty()) {
            builder.append('&');
        }
        return builder.toString();
    }

    public static String initials(String value) {
        if (value == null || value.isBlank()) {
            return "?";
        }
        String trimmed = value.trim();
        String[] parts = trimmed.split("[._\\-\\s]+");
        if (parts.length >= 2 && !parts[0].isEmpty() && !parts[1].isEmpty()) {
            return (parts[0].substring(0, 1) + parts[1].substring(0, 1)).toUpperCase(Locale.ROOT);
        }
        return trimmed.substring(0, Math.min(2, trimmed.length())).toUpperCase(Locale.ROOT);
    }

    private boolean isAuthenticationFailure(Throwable failure) {
        return failure instanceof KeyMasterException keyMaster
                && keyMaster.getCode() == ru.zeker.keymaster.exception.ErrorCode.UNAUTHORIZED;
    }
}

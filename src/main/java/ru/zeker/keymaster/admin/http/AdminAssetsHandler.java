package ru.zeker.keymaster.admin.http;

import io.vertx.core.Handler;
import io.vertx.core.buffer.Buffer;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;

import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import java.util.regex.Pattern;

@Slf4j
@ApplicationScoped
public class AdminAssetsHandler implements Handler<RoutingContext> {

    private static final String PREFIX = "/admin/assets/";
    private static final String CLASSPATH_PREFIX = "META-INF/resources/admin/";
    private static final Pattern SAFE_PATH = Pattern.compile("[A-Za-z0-9._/-]+");
    private static final Map<String, String> CONTENT_TYPES = Map.ofEntries(
            Map.entry("css", "text/css; charset=UTF-8"),
            Map.entry("js", "application/javascript; charset=UTF-8"),
            Map.entry("svg", "image/svg+xml"),
            Map.entry("png", "image/png"),
            Map.entry("jpg", "image/jpeg"),
            Map.entry("jpeg", "image/jpeg"),
            Map.entry("ico", "image/x-icon"),
            Map.entry("woff2", "font/woff2")
    );

    @Override
    public void handle(RoutingContext ctx) {
        String path = ctx.normalizedPath();
        if (!path.startsWith(PREFIX)) {
            httpNotFound(ctx);
            return;
        }
        String relative = path.substring(PREFIX.length());
        if (relative.isBlank()
                || relative.startsWith("/")
                || relative.contains("..")
                || relative.contains("//")
                || relative.contains("\\")
                || !SAFE_PATH.matcher(relative).matches()) {
            httpNotFound(ctx);
            return;
        }

        String extension = extensionOf(relative);
        String contentType = CONTENT_TYPES.get(extension);
        if (contentType == null) {
            httpNotFound(ctx);
            return;
        }

        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        if (loader == null) {
            loader = AdminAssetsHandler.class.getClassLoader();
        }

        try (InputStream stream = loader.getResourceAsStream(CLASSPATH_PREFIX + relative)) {
            if (stream == null) {
                httpNotFound(ctx);
                return;
            }
            byte[] bytes = stream.readAllBytes();
            ctx.response().setStatusCode(200);
            ctx.response().putHeader("Content-Type", contentType);
            ctx.response().putHeader("Content-Length", Integer.toString(bytes.length));
            ctx.response().end(Buffer.buffer(bytes));
        } catch (IOException e) {
            log.warn("Failed to read admin UI asset: {}", relative);
            ctx.response().setStatusCode(500);
            ctx.response().end();
        }
    }

    private static String extensionOf(String path) {
        int dot = path.lastIndexOf('.');
        if (dot < 0 || dot == path.length() - 1) {
            return "";
        }
        return path.substring(dot + 1).toLowerCase(java.util.Locale.ROOT);
    }

    private static void httpNotFound(RoutingContext ctx) {
        ctx.response().setStatusCode(404);
        ctx.response().putHeader("Content-Type", "text/plain; charset=UTF-8");
        ctx.response().end("Not found");
    }
}

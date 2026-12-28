package ru.zeker.keymaster.admin.view;

import io.quarkus.qute.TemplateExtension;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Locale;

@TemplateExtension(namespace = "ui")
public final class AdminTemplateExtensions {

    private static final DateTimeFormatter DATE_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE =
            DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);

    private AdminTemplateExtensions() {
    }

    public static String dateTime(Instant value) {
        return value == null ? "—" : DATE_TIME.format(value);
    }

    public static String date(Instant value) {
        return value == null ? "—" : DATE.format(value);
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

    public static String nav(String active, String item) {
        return item.equals(active) ? "nav-item nav-item-active" : "nav-item";
    }

    public static String pageUrl(String path, String query, String pageParam, int page) {
        String parameter = pageParam == null || pageParam.isBlank() ? "page" : pageParam;
        StringBuilder url = new StringBuilder(path == null ? "" : path);
        url.append('?');
        if (query != null && !query.isBlank()) {
            url.append(query);
            if (!query.endsWith("&")) {
                url.append('&');
            }
        }
        url.append(encode(parameter)).append('=').append(page);
        return url.toString();
    }

    public static String enumName(Object value) {
        if (value instanceof Enum<?> enumValue) {
            return enumValue.name();
        }
        return value == null ? "" : value.toString();
    }

    public static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        if (value.length() <= max) {
            return value;
        }
        return value.substring(0, Math.max(0, max - 1)) + "…";
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}

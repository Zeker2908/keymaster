package ru.zeker.keymaster.admin.i18n;

import io.quarkus.runtime.annotations.RegisterForReflection;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;

@ApplicationScoped
public class AdminI18n {

    public static final String LANGUAGE_COOKIE = "km_admin_lang";
    public static final String DEFAULT_LANGUAGE = "ru";
    public static final String ENGLISH = "en";
    public static final String RUSSIAN = "ru";
    private static final List<String> SUPPORTED = List.of(RUSSIAN, ENGLISH);
    private static final int LANGUAGE_COOKIE_MAX_AGE_SECONDS = 365 * 24 * 60 * 60;

    private final Map<String, Map<String, String>> catalogs;

    public AdminI18n() {
        this.catalogs = loadCatalogs();
    }

    public static boolean isSupported(String language) {
        return language != null && SUPPORTED.contains(language.toLowerCase(Locale.ROOT));
    }

    public static String normalizeLanguage(String raw) {
        if (raw == null) {
            return DEFAULT_LANGUAGE;
        }
        String value = raw.trim().toLowerCase(Locale.ROOT);
        if (value.startsWith("en")) {
            return ENGLISH;
        }
        if (value.startsWith("ru")) {
            return RUSSIAN;
        }
        return DEFAULT_LANGUAGE;
    }

    public String resolveLanguage(RoutingContext ctx) {
        String cookie = cookieValue(ctx, LANGUAGE_COOKIE);
        if (cookie == null) {
            return DEFAULT_LANGUAGE;
        }
        return normalizeLanguage(cookie);
    }

    public Translator translator(RoutingContext ctx) {
        return translator(resolveLanguage(ctx));
    }

    public Translator translator(String language) {
        String normalized = normalizeLanguage(language);
        Map<String, String> messages = catalogs.getOrDefault(normalized, catalogs.get(DEFAULT_LANGUAGE));
        Map<String, String> fallback = catalogs.getOrDefault(DEFAULT_LANGUAGE, Map.of());
        return new Translator(normalized, messages, fallback);
    }

    public String languageCookie(String language) {
        String normalized = normalizeLanguage(language);
        return LANGUAGE_COOKIE + "=" + normalized
                + "; Path=/; Max-Age=" + LANGUAGE_COOKIE_MAX_AGE_SECONDS + "; SameSite=Lax";
    }

    private static String cookieValue(RoutingContext ctx, String name) {
        String header = ctx.request().getHeader("Cookie");
        if (header == null || header.isBlank()) {
            return null;
        }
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

    private static Map<String, Map<String, String>> loadCatalogs() {
        Map<String, Map<String, String>> loaded = new LinkedHashMap<>();
        for (String language : SUPPORTED) {
            String resource = "/admin/i18n/messages_" + language + ".properties";
            Properties properties = new Properties();
            try (InputStream stream = AdminI18n.class.getResourceAsStream(resource)) {
                if (stream == null) {
                    throw new IllegalStateException("Missing admin UI translation catalog: " + resource);
                }
                properties.load(new InputStreamReader(stream, StandardCharsets.UTF_8));
            } catch (IOException e) {
                throw new IllegalStateException("Failed to load admin UI translation catalog: " + resource, e);
            }
            Map<String, String> messages = new LinkedHashMap<>();
            for (String key : properties.stringPropertyNames()) {
                messages.put(key, properties.getProperty(key));
            }
            loaded.put(language, Map.copyOf(messages));
        }
        return Map.copyOf(loaded);
    }

    @RegisterForReflection
    public static final class Translator {

        private final String language;
        private final Map<String, String> messages;
        private final Map<String, String> fallback;

        private Translator(String language, Map<String, String> messages, Map<String, String> fallback) {
            this.language = language;
            this.messages = messages;
            this.fallback = fallback;
        }

        public String language() {
            return language;
        }

        public String get(String key) {
            if (key == null) {
                return "";
            }
            String value = messages.get(key);
            if (value == null) {
                value = fallback.get(key);
            }
            return value == null ? key : value;
        }

        public String fmt(String key, Object... values) {
            return format(get(key), values);
        }

        public String fmt1(String key, Object value0) {
            return format(get(key), new Object[]{value0});
        }

        public String fmt2(String key, Object value0, Object value1) {
            return format(get(key), new Object[]{value0, value1});
        }

        public String fmt3(String key, Object value0, Object value1, Object value2) {
            return format(get(key), new Object[]{value0, value1, value2});
        }

        private static String format(String pattern, Object[] values) {
            StringBuilder result = new StringBuilder();
            int index = 0;
            while (index < pattern.length()) {
                int open = pattern.indexOf('{', index);
                if (open < 0) {
                    result.append(pattern, index, pattern.length());
                    return result.toString();
                }
                int close = pattern.indexOf('}', open + 1);
                if (close < 0) {
                    result.append(pattern, index, pattern.length());
                    return result.toString();
                }
                result.append(pattern, index, open);
                String placeholder = pattern.substring(open + 1, close);
                if (placeholder.isEmpty() || !placeholder.chars().allMatch(Character::isDigit)) {
                    result.append(pattern, open, close + 1);
                } else {
                    int position = Integer.parseInt(placeholder);
                    if (position >= 0 && position < values.length) {
                        Object value = values[position];
                        result.append(value == null ? "" : value);
                    } else {
                        result.append(pattern, open, close + 1);
                    }
                }
                index = close + 1;
            }
            return result.toString();
        }
    }
}

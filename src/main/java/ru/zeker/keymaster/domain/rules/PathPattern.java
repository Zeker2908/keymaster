package ru.zeker.keymaster.domain.rules;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Шаблон пути в формате гейтвея.
 *
 * <ul>
 *   <li>литерал совпадает с одним сегментом ровно;</li>
 *   <li>{@code {name}} совпадает с одним непустым сегментом;</li>
 *   <li>{@code **} совпадает с любым хвостом, включая пустой, и допустим только последним.</li>
 * </ul>
 *
 * <p>Пути проверяются строже, чем {@code gatekeeper}: дополнительно запрещены
 * обратный слэш, {@code ;}, {@code %}, пробелы и управляющие символы, а также
 * сегменты {@code .} и {@code ..}. Такие правила всё равно не смогли бы
 * совпасть с путём, который пропускает гейтвей.</p>
 */
public final class PathPattern {

    private static final String SEP = "/";
    private static final String REST = "**";
    private static final char PARAM_OPEN = '{';
    private static final char PARAM_CLOSE = '}';
    private static final char PARAM_UNDERSCORE = '_';

    private final String value;
    private final List<Segment> segments;

    private PathPattern(String value, List<Segment> segments) {
        this.value = value;
        this.segments = segments;
    }

    public static PathPattern parse(String path) {
        if (path == null) {
            throw RulePatternException.invalidPath(null, "must not be null");
        }
        if (!path.startsWith(SEP)) {
            throw RulePatternException.invalidPath(path, "must start with '/'");
        }

        checkForbiddenCharacters(path);

        String body = path.substring(1);
        if (body.isEmpty()) {
            return new PathPattern(path, List.of());
        }

        String[] parts = body.split(SEP, -1);
        List<Segment> segments = new ArrayList<>(parts.length);

        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty()) {
                throw RulePatternException.invalidPath(path, "segment cannot be empty");
            }
            if (".".equals(part) || "..".equals(part)) {
                throw RulePatternException.invalidPath(path, "'.' and '..' are not allowed");
            }

            Segment segment = parseSegment(path, part);
            if (segment.kind == SegmentKind.REST && i != parts.length - 1) {
                throw RulePatternException.invalidPath(path, "** must be the last segment");
            }
            segments.add(segment);
        }

        return new PathPattern(path, List.copyOf(segments));
    }

    /**
     * Проверяет конкретный путь. Путь должен начинаться с {@code /};
     * остальные проверки безопасности выполняются на входе гейтвея.
     */
    public boolean matches(String path) {
        if (path == null || !path.startsWith(SEP)) {
            return false;
        }

        String body = path.substring(1);
        if (body.isEmpty()) {
            return segments.isEmpty() || segments.getFirst().kind == SegmentKind.REST;
        }

        String[] parts = body.split(SEP, -1);
        int index = 0;

        for (Segment segment : segments) {
            if (segment.kind == SegmentKind.REST) {
                return true;
            }
            if (index >= parts.length) {
                return false;
            }

            String part = parts[index++];
            if (segment.kind == SegmentKind.LITERAL && !segment.literal.equals(part)) {
                return false;
            }
            if (segment.kind == SegmentKind.PARAM && part.isEmpty()) {
                return false;
            }
        }

        return index == parts.length;
    }

    /**
     * Проверяет, существует ли конкретный путь, который начинается с {@code prefix}
     * и совпадает с шаблоном. {@code prefix} должен быть литеральным путём без
     * параметров и {@code **}.
     */
    public boolean canMatchUnder(String prefix) {
        if (prefix == null || !prefix.startsWith(SEP)) {
            return false;
        }

        String body = prefix.substring(1);
        String[] prefixParts = body.isEmpty() ? new String[0] : body.split(SEP, -1);
        int index = 0;

        for (Segment segment : segments) {
            if (segment.kind == SegmentKind.REST) {
                return true;
            }
            if (index >= prefixParts.length) {
                // Шаблон длиннее prefix: оставшиеся сегменты всегда можно дополнить.
                return true;
            }

            String part = prefixParts[index++];
            if (segment.kind == SegmentKind.LITERAL) {
                if (!segment.literal.equals(part)) {
                    return false;
                }
            } else if (part.isEmpty()) {
                return false;
            }
        }

        return index == prefixParts.length;
    }

    public String value() {
        return value;
    }

    /**
     * Длина шаблона в символах, как {@code char_length()} в PostgreSQL.
     */
    public int length() {
        return value.codePointCount(0, value.length());
    }

    @Override
    public boolean equals(Object other) {
        return this == other || other instanceof PathPattern that && value.equals(that.value);
    }

    @Override
    public int hashCode() {
        return Objects.hashCode(value);
    }

    @Override
    public String toString() {
        return value;
    }

    private static Segment parseSegment(String pattern, String part) {
        if (REST.equals(part)) {
            return new Segment(SegmentKind.REST, null);
        }

        boolean opens = part.charAt(0) == PARAM_OPEN;
        boolean closes = part.charAt(part.length() - 1) == PARAM_CLOSE;

        if (opens || closes) {
            if (!opens || !closes) {
                throw RulePatternException.invalidPath(pattern,
                        "reserved characters in segment " + quote(part));
            }
            String name = part.substring(1, part.length() - 1);
            if (!isValidParamName(name)) {
                throw RulePatternException.invalidPath(pattern, "invalid param name: " + quote(name));
            }
            return new Segment(SegmentKind.PARAM, null);
        }

        if (part.indexOf('*') >= 0 || part.indexOf(PARAM_OPEN) >= 0 || part.indexOf(PARAM_CLOSE) >= 0) {
            throw RulePatternException.invalidPath(pattern,
                    "reserved characters in segment " + quote(part));
        }

        if (!isValidLiteral(part)) {
            throw RulePatternException.invalidPath(pattern,
                    "literal segment " + quote(part)
                            + " may contain only letters, digits, '.', '_', '~' and '-'");
        }

        return new Segment(SegmentKind.LITERAL, part);
    }

    private static boolean isValidLiteral(String part) {
        for (int i = 0; i < part.length(); i++) {
            char c = part.charAt(i);
            if (!isAsciiLetter(c) && !isAsciiDigit(c)
                    && c != '.' && c != '_' && c != '~' && c != '-') {
                return false;
            }
        }
        return true;
    }

    private static boolean isValidParamName(String name) {
        if (name.isEmpty()) {
            return false;
        }

        char first = name.charAt(0);
        if (!isAsciiLetter(first) && first != PARAM_UNDERSCORE) {
            return false;
        }

        for (int i = 1; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!isAsciiLetter(c) && !isAsciiDigit(c) && c != PARAM_UNDERSCORE) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAsciiLetter(char c) {
        return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
    }

    private static boolean isAsciiDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static void checkForbiddenCharacters(String path) {
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '\\' || c == ';') {
                throw RulePatternException.invalidPath(path,
                        "backslash and ';' are not allowed");
            }
            if (c == '%') {
                throw RulePatternException.invalidPath(path,
                        "percent-encoded characters are not allowed");
            }
            if (Character.isISOControl(c) || Character.isWhitespace(c) || Character.isSpaceChar(c)) {
                throw RulePatternException.invalidPath(path,
                        "control characters and whitespace are not allowed");
            }
        }
    }

    private static String quote(String value) {
        return value == null ? "null" : '"' + value + '"';
    }

    private enum SegmentKind {
        LITERAL,
        PARAM,
        REST
    }

    private record Segment(SegmentKind kind, String literal) {
    }
}

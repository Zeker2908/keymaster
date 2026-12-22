package ru.zeker.keymaster.domain.rules;

public final class RulePatternException extends IllegalArgumentException {

    private final String input;
    private final String reason;

    private RulePatternException(String kind, String input, String reason) {
        super("invalid " + kind + " " + quote(input) + ": " + reason);
        this.input = input;
        this.reason = reason;
    }

    public static RulePatternException invalidPath(String path, String reason) {
        return new RulePatternException("path", path, reason);
    }

    public static RulePatternException invalidMethod(String method, String reason) {
        return new RulePatternException("method", method, reason);
    }

    public static RulePatternException invalidService(String service, String reason) {
        return new RulePatternException("service", service, reason);
    }

    public String input() {
        return input;
    }

    public String reason() {
        return reason;
    }

    private static String quote(String value) {
        return value == null ? "null" : '"' + value + '"';
    }
}

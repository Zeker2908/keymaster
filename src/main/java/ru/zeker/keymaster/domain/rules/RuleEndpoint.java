package ru.zeker.keymaster.domain.rules;

import java.util.Objects;

/**
 * Разрешённый эндпоинт: HTTP-метод плюс шаблон пути.
 */
public record RuleEndpoint(RuleMethod method, PathPattern path) {

    public RuleEndpoint {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(path, "path");
    }

    public static RuleEndpoint parse(String method, String path) {
        return new RuleEndpoint(RuleMethod.parse(method), PathPattern.parse(path));
    }

    public boolean matches(String method, String path) {
        return this.method.matches(method) && this.path.matches(path);
    }
}

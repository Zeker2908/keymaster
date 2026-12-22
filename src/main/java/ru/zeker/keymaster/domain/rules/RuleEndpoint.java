package ru.zeker.keymaster.domain.rules;

import java.util.Objects;

public record RuleEndpoint(ServiceName service, RuleMethod method, PathPattern path) {

    public RuleEndpoint {
        Objects.requireNonNull(service, "service");
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(path, "path");
    }

    public static RuleEndpoint parse(String service, String method, String path) {
        return new RuleEndpoint(ServiceName.parse(service), RuleMethod.parse(method), PathPattern.parse(path));
    }

    public boolean matches(String method, String path) {
        return this.method.matches(method) && this.path.matches(path);
    }
}

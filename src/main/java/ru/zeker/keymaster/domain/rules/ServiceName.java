package ru.zeker.keymaster.domain.rules;

import ru.zeker.keymaster.domain.Patterns;

import java.util.regex.Pattern;

public final class ServiceName {

    private static final Pattern PATTERN = Pattern.compile(Patterns.SERVICE_NAME);

    private final String value;

    private ServiceName(String value) {
        this.value = value;
    }

    public static ServiceName parse(String service) {
        if (service == null) {
            throw RulePatternException.invalidService(null, "must not be null");
        }
        if (!PATTERN.matcher(service).matches()) {
            throw RulePatternException.invalidService(service,
                    "must match " + Patterns.SERVICE_NAME);
        }
        return new ServiceName(service);
    }

    public String value() {
        return value;
    }

    @Override
    public boolean equals(Object other) {
        return this == other || other instanceof ServiceName that && value.equals(that.value);
    }

    @Override
    public int hashCode() {
        return value.hashCode();
    }

    @Override
    public String toString() {
        return value;
    }
}

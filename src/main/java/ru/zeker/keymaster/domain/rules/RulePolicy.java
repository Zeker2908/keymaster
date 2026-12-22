package ru.zeker.keymaster.domain.rules;

import java.util.List;

public record RulePolicy(
        List<String> protectedAdminPrefixes
) {

    public static final RulePolicy DEFAULT = new RulePolicy(List.of("/admin"));

    public RulePolicy {
        protectedAdminPrefixes = copyAndValidate(protectedAdminPrefixes, "protectedAdminPrefixes");
    }

    public boolean isOnAdminPath(PathPattern path) {
        return protectedAdminPrefixes.stream().anyMatch(path::canMatchUnder);
    }

    private static List<String> copyAndValidate(List<String> values, String name) {
        if (values == null || values.isEmpty()) {
            throw new IllegalArgumentException(name + " must not be empty");
        }
        for (String value : values) {
            if (value == null || !value.startsWith("/")) {
                throw new IllegalArgumentException(name + " must contain absolute paths");
            }
        }
        return List.copyOf(values);
    }
}

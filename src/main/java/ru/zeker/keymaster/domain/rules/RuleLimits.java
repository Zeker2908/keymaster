package ru.zeker.keymaster.domain.rules;

public record RuleLimits(
        int maxRoles,
        int maxRulesPerRole,
        int maxPublicRules,
        int maxTotalRules,
        int maxPathLength
) {

    public static final RuleLimits DEFAULT = new RuleLimits(1_000, 200, 2_000, 2_000, 256);

    public RuleLimits {
        requirePositive(maxRoles, "maxRoles");
        requirePositive(maxRulesPerRole, "maxRulesPerRole");
        requirePositive(maxPublicRules, "maxPublicRules");
        requirePositive(maxTotalRules, "maxTotalRules");
        requirePositive(maxPathLength, "maxPathLength");
    }

    private static void requirePositive(int value, String name) {
        if (value <= 0) {
            throw new IllegalArgumentException(name + " must be positive");
        }
    }
}

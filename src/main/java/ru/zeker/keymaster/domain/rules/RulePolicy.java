package ru.zeker.keymaster.domain.rules;

import java.util.List;

/**
 * Защищённые пути, которые нельзя открывать публичными правилами.
 *
 * @param protectedAdminPrefixes префиксы административного API; запрещены и сам путь,
 *                               и любое вложение под ним
 * @param protectedRulesPaths    точные пути выдачи правил гейтвею
 */
public record RulePolicy(
        List<String> protectedAdminPrefixes,
        List<String> protectedRulesPaths
) {

    public static final RulePolicy DEFAULT = new RulePolicy(List.of("/admin"), List.of("/rules"));

    public RulePolicy {
        protectedAdminPrefixes = copyAndValidate(protectedAdminPrefixes, "protectedAdminPrefixes");
        protectedRulesPaths = copyAndValidate(protectedRulesPaths, "protectedRulesPaths");
    }

    /**
     * Путь попадает под административный префикс, если совпадает с ним
     * или вложен в него.
     */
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

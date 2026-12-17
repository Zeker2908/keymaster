package ru.zeker.keymaster.domain.rules;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Проверяет набор правил перед сохранением и публикацией в гейтвей.
 * Возвращает все найденные нарушения, а не первое встреченное.
 */
public final class RulesValidator {

    private RulesValidator() {
    }

    public static List<RuleViolation> validate(RuleSet ruleSet, RuleLimits limits) {
        return validate(ruleSet, limits, RulePolicy.DEFAULT);
    }

    public static List<RuleViolation> validate(RuleSet ruleSet, RuleLimits limits, RulePolicy policy) {
        Objects.requireNonNull(ruleSet, "ruleSet");
        Objects.requireNonNull(limits, "limits");
        Objects.requireNonNull(policy, "policy");

        List<RuleViolation> violations = new ArrayList<>();
        Set<String> roleNames = new HashSet<>();
        int roleRuleCount = 0;
        boolean anyRoleHasRules = false;

        if (ruleSet.roles().size() > limits.maxRoles()) {
            violations.add(new RuleViolation(
                    RuleViolation.Code.TOO_MANY_ROLES,
                    "roles",
                    "roles must not exceed " + limits.maxRoles()
                            + ", got " + ruleSet.roles().size()));
        }

        for (int roleIndex = 0; roleIndex < ruleSet.roles().size(); roleIndex++) {
            RoleRules roleRules = ruleSet.roles().get(roleIndex);
            String role = roleRules.role();
            String roleLocation = "roles[" + roleIndex + "]";
            boolean named = role != null && !role.isBlank();

            if (!named) {
                violations.add(new RuleViolation(
                        RuleViolation.Code.EMPTY_ROLE,
                        roleLocation,
                        "role name must not be blank"));
            } else if (!roleNames.add(role)) {
                violations.add(new RuleViolation(
                        RuleViolation.Code.DUPLICATE_ROLE,
                        roleLocation,
                        "duplicate role " + quote(role)));
            }

            List<RuleEndpoint> rules = roleRules.rules();
            roleRuleCount += rules.size();
            if (named && !rules.isEmpty()) {
                anyRoleHasRules = true;
            }

            String ruleLocation = named ? "role " + quote(role) : roleLocation;
            if (rules.size() > limits.maxRulesPerRole()) {
                violations.add(new RuleViolation(
                        RuleViolation.Code.TOO_MANY_RULES_FOR_ROLE,
                        ruleLocation,
                        "role must not have more than " + limits.maxRulesPerRole()
                                + " rules, got " + rules.size()));
            }

            checkRules(rules, ruleLocation, limits, violations);
        }

        int totalRules = roleRuleCount + ruleSet.publicRules().size();
        if (totalRules > limits.maxTotalRules()) {
            violations.add(new RuleViolation(
                    RuleViolation.Code.TOO_MANY_TOTAL_RULES,
                    "rules",
                    "total rules must not exceed " + limits.maxTotalRules()
                            + ", got " + totalRules));
        }

        if (ruleSet.publicRules().size() > limits.maxPublicRules()) {
            violations.add(new RuleViolation(
                    RuleViolation.Code.TOO_MANY_PUBLIC_RULES,
                    "public",
                    "public rules must not exceed " + limits.maxPublicRules()
                            + ", got " + ruleSet.publicRules().size()));
        }

        checkRules(ruleSet.publicRules(), "public", limits, violations);
        checkPublicPaths(ruleSet.publicRules(), policy, violations);

        if (!anyRoleHasRules) {
            violations.add(new RuleViolation(
                    RuleViolation.Code.NO_ROLE_RULES,
                    "roles",
                    "at least one role must have at least one rule"));
        }

        return List.copyOf(violations);
    }

    private static void checkRules(
            List<RuleEndpoint> rules,
            String baseLocation,
            RuleLimits limits,
            List<RuleViolation> violations
    ) {
        Set<String> seen = new HashSet<>();

        for (int index = 0; index < rules.size(); index++) {
            RuleEndpoint rule = rules.get(index);
            String location = ruleLocation(baseLocation, index);

            if (rule.path().length() > limits.maxPathLength()) {
                violations.add(new RuleViolation(
                        RuleViolation.Code.PATH_TOO_LONG,
                        location,
                        "path length " + rule.path().length()
                                + " exceeds " + limits.maxPathLength()));
            }

            if (!seen.add(endpointKey(rule))) {
                violations.add(new RuleViolation(
                        RuleViolation.Code.DUPLICATE_RULE,
                        location,
                        "duplicate rule " + rule.method().value() + " " + rule.path().value()));
            }
        }
    }

    private static void checkPublicPaths(
            List<RuleEndpoint> publicRules,
            RulePolicy policy,
            List<RuleViolation> violations
    ) {
        for (int index = 0; index < publicRules.size(); index++) {
            RuleEndpoint rule = publicRules.get(index);
            String protectedPath = null;

            for (String prefix : policy.protectedAdminPrefixes()) {
                if (rule.path().canMatchUnder(prefix)) {
                    protectedPath = prefix + "/**";
                    break;
                }
            }

            if (protectedPath == null) {
                for (String rulesPath : policy.protectedRulesPaths()) {
                    if (rule.path().matches(rulesPath)) {
                        protectedPath = rulesPath;
                        break;
                    }
                }
            }

            if (protectedPath != null) {
                violations.add(new RuleViolation(
                        RuleViolation.Code.PUBLIC_PROTECTED_PATH,
                        "public[" + index + "]",
                        "public rule " + rule.method().value() + " " + rule.path().value()
                                + " matches protected path " + protectedPath));
            }
        }
    }

    private static String endpointKey(RuleEndpoint rule) {
        return rule.method().value() + " " + rule.path().value();
    }

    private static String ruleLocation(String baseLocation, int index) {
        if ("public".equals(baseLocation)) {
            return "public[" + index + "]";
        }
        return baseLocation + " rule #" + index;
    }

    private static String quote(String value) {
        return '"' + value + '"';
    }
}

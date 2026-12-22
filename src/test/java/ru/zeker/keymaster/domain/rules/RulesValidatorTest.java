package ru.zeker.keymaster.domain.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RulesValidatorTest {

    private static final RuleLimits LIMITS = RuleLimits.DEFAULT;

    @Test
    void acceptsValidRuleSet() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin", rule("GET", "/admin/**"))),
                List.of(rule("POST", "/auth/login")));

        assertTrue(RulesValidator.validate(rules, LIMITS).isEmpty());
    }

    @Test
    void reportsBlankRoleName() {
        RuleSet rules = new RuleSet(List.of(RoleRules.of("", rule("GET", "/a"))), List.of());

        assertTrue(hasCode(rules, RuleViolation.Code.EMPTY_ROLE));
        assertTrue(hasCode(rules, RuleViolation.Code.NO_ROLE_RULES));
    }

    @Test
    void reportsDuplicateRoleNames() {
        RuleSet rules = new RuleSet(List.of(
                RoleRules.of("admin", rule("GET", "/a")),
                RoleRules.of("admin", rule("GET", "/b"))), List.of());

        assertTrue(hasCode(rules, RuleViolation.Code.DUPLICATE_ROLE));
    }

    @Test
    void reportsDuplicateRulesInsideRoleAfterNormalization() {
        RuleSet rules = new RuleSet(List.of(
                RoleRules.of("admin", rule("get", "/a"), rule("GET", "/a"))), List.of());

        assertTrue(hasCode(rules, RuleViolation.Code.DUPLICATE_RULE));
    }

    @Test
    void reportsDuplicatePublicRules() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin", rule("GET", "/a"))),
                List.of(rule("get", "/public"), rule("GET", "/public")));

        assertEquals(1, RulesValidator.validate(rules, LIMITS).stream()
                .filter(v -> v.code() == RuleViolation.Code.DUPLICATE_RULE)
                .count());
    }

    @Test
    void reportsRoleLimit() {
        RuleSet rules = new RuleSet(List.of(
                RoleRules.of("admin", rule("GET", "/a")),
                RoleRules.of("user", rule("GET", "/b"))), List.of());

        assertTrue(hasCode(rules, new RuleLimits(1, 10, 10, 10, 256),
                RuleViolation.Code.TOO_MANY_ROLES));
    }

    @Test
    void reportsRulesPerRoleLimit() {
        RuleSet rules = new RuleSet(List.of(
                RoleRules.of("admin", rule("GET", "/a"), rule("GET", "/b"))), List.of());

        assertTrue(hasCode(rules, new RuleLimits(10, 1, 10, 10, 256),
                RuleViolation.Code.TOO_MANY_RULES_FOR_ROLE));
    }

    @Test
    void reportsPublicRulesLimit() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin", rule("GET", "/a"))),
                List.of(rule("GET", "/public/a"), rule("GET", "/public/b")));

        assertTrue(hasCode(rules, new RuleLimits(10, 10, 1, 10, 256),
                RuleViolation.Code.TOO_MANY_PUBLIC_RULES));
    }

    @Test
    void reportsTotalRulesLimitIncludingPublicRules() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin", rule("GET", "/a"))),
                List.of(rule("GET", "/public")));

        assertTrue(hasCode(rules, new RuleLimits(10, 10, 10, 1, 256),
                RuleViolation.Code.TOO_MANY_TOTAL_RULES));
    }

    @Test
    void reportsPathLengthLimit() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin", rule("GET", "/abcdef"))), List.of());

        assertTrue(hasCode(rules, new RuleLimits(10, 10, 10, 10, 5),
                RuleViolation.Code.PATH_TOO_LONG));
    }

    @Test
    void requiresAtLeastOneRoleRule() {
        assertTrue(hasCode(new RuleSet(List.of(), List.of()), RuleViolation.Code.NO_ROLE_RULES));
        assertTrue(hasCode(new RuleSet(List.of(RoleRules.of("admin")), List.of()),
                RuleViolation.Code.NO_ROLE_RULES));
        assertTrue(hasCode(new RuleSet(List.of(), List.of(rule("POST", "/auth/login"))),
                RuleViolation.Code.NO_ROLE_RULES));
    }

    @Test
    void reportsPublicRulesThatMatchProtectedPaths() {
        for (String path : new String[]{
                "/admin", "/admin/x", "/admin/foo", "/admin/{id}", "/admin/users/{id}",
                "/admin/**", "/{x}", "/{x}/**", "/**"
        }) {
            RuleSet rules = new RuleSet(
                    List.of(RoleRules.of("admin", rule("GET", "/a"))),
                    List.of(rule("GET", path)));

            assertTrue(hasCode(rules, RuleViolation.Code.PUBLIC_PROTECTED_PATH), path);
        }
    }

    @Test
    void allowsPublicRulesOutsideProtectedPaths() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin", rule("GET", "/a"))),
                List.of(
                        rule("GET", "/public/**"),
                        rule("GET", "/admin-panel"),
                        rule("GET", "/rules"),
                        rule("GET", "/rules/**"),
                        rule("GET", "/rules/x"),
                        rule("GET", "/api/keymaster/v1/rules")));

        assertTrue(RulesValidator.validate(rules, LIMITS).isEmpty());
    }

    @Test
    void allowsRoleRulesOnAdminPaths() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin", rule("*", "/admin/**"))),
                List.of(rule("POST", "/auth/login")));

        assertTrue(RulesValidator.validate(rules, LIMITS).isEmpty());
    }

    @Test
    void allowsTheSameRuleInDifferentRoles() {
        RuleSet rules = new RuleSet(List.of(
                RoleRules.of("admin", rule("GET", "/a")),
                RoleRules.of("user", rule("GET", "/a"))), List.of());

        assertTrue(RulesValidator.validate(rules, LIMITS).isEmpty());
    }

    @Test
    void allowsTheSameRuleInDifferentServices() {
        RuleSet rules = new RuleSet(
                List.of(RoleRules.of("admin",
                        RuleEndpoint.parse("keymaster", "GET", "/a"),
                        RuleEndpoint.parse("gatekeeper", "GET", "/a"))),
                List.of(
                        RuleEndpoint.parse("keymaster", "POST", "/login"),
                        RuleEndpoint.parse("gatekeeper", "POST", "/login")));

        assertTrue(RulesValidator.validate(rules, LIMITS).isEmpty());
    }

    private static boolean hasCode(RuleSet rules, RuleViolation.Code code) {
        return hasCode(rules, LIMITS, code);
    }

    private static boolean hasCode(RuleSet rules, RuleLimits limits, RuleViolation.Code code) {
        return RulesValidator.validate(rules, limits).stream().anyMatch(v -> v.code() == code);
    }

    private static RuleEndpoint rule(String method, String path) {
        return RuleEndpoint.parse("keymaster", method, path);
    }
}

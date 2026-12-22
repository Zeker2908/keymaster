package ru.zeker.keymaster.domain.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleSetTest {

    private final RuleSet rules = new RuleSet(
            List.of(
                    RoleRules.of("reader", rule("GET", "/docs/**")),
                    RoleRules.of("writer", rule("POST", "/docs/{id}"))),
            List.of(rule("POST", "/auth/login")));

    @Test
    void matchesPublicEndpointByMethodAndPath() {
        assertTrue(rules.isPublic("POST", "/auth/login"));
        assertFalse(rules.isPublic("GET", "/auth/login"));
        assertFalse(rules.isPublic("POST", "/auth/refresh"));
    }

    @Test
    void unionsRulesOfAllRoles() {
        assertTrue(rules.isAllowed(List.of("reader", "writer"), "GET", "/docs/a/b"));
        assertTrue(rules.isAllowed(List.of("reader", "writer"), "POST", "/docs/7"));
        assertFalse(rules.isAllowed(List.of("reader", "writer"), "DELETE", "/docs/7"));
    }

    @Test
    void deniesUnknownRole() {
        assertFalse(rules.isAllowed(List.of("ghost"), "GET", "/docs/a"));
    }

    private static RuleEndpoint rule(String method, String path) {
        return RuleEndpoint.parse("keymaster", method, path);
    }
}

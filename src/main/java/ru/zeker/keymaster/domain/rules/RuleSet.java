package ru.zeker.keymaster.domain.rules;

import java.util.ArrayList;
import java.util.List;

/**
 * Набор RBAC-правил в том виде, в котором он уходит в гейтвей.
 * Роли хранятся списком, чтобы валидатор мог сообщить о пустых и повторяющихся именах.
 */
public record RuleSet(List<RoleRules> roles, List<RuleEndpoint> publicRules) {

    public RuleSet {
        roles = roles == null ? List.of() : List.copyOf(roles);
        publicRules = publicRules == null ? List.of() : List.copyOf(publicRules);
    }

    public boolean isPublic(String method, String path) {
        return publicRules.stream().anyMatch(rule -> rule.matches(method, path));
    }

    public boolean isAllowed(List<String> roleNames, String method, String path) {
        return roles.stream()
                .filter(role -> roleNames.contains(role.role()))
                .flatMap(role -> role.rules().stream())
                .anyMatch(rule -> rule.matches(method, path));
    }

    public RuleSet addRoleRule(String roleName, RuleEndpoint endpoint) {
        List<RoleRules> updatedRoles = new ArrayList<>(roles.size() + 1);
        boolean found = false;

        for (RoleRules role : roles) {
            if (!role.role().equals(roleName)) {
                updatedRoles.add(role);
                continue;
            }

            List<RuleEndpoint> updatedRules = new ArrayList<>(role.rules());
            updatedRules.add(endpoint);

            updatedRoles.add(new RoleRules(role.role(), updatedRules));
            found = true;
        }

        if (!found) {
            updatedRoles.add(new RoleRules(roleName, List.of(endpoint)));
        }

        return new RuleSet(updatedRoles, publicRules);
    }

    public RuleSet removeRoleRule(String roleName, RuleEndpoint endpoint) {
        List<RoleRules> updatedRoles = new ArrayList<>(roles.size());

        for (RoleRules role : roles) {
            if (!role.role().equals(roleName)) {
                updatedRoles.add(role);
                continue;
            }

            List<RuleEndpoint> remaining = role.rules().stream()
                    .filter(rule -> !sameEndpoint(rule, endpoint))
                    .toList();

            if (!remaining.isEmpty()) {
                updatedRoles.add(new RoleRules(role.role(), remaining));
            }
        }

        return new RuleSet(updatedRoles, publicRules);
    }

    public RuleSet addPublicRule(RuleEndpoint endpoint) {
        List<RuleEndpoint> updated = new ArrayList<>(publicRules);
        updated.add(endpoint);

        return new RuleSet(roles, updated);
    }

    public RuleSet removePublicRule(RuleEndpoint endpoint) {
        List<RuleEndpoint> updated = publicRules.stream()
                .filter(rule -> !sameEndpoint(rule, endpoint))
                .toList();

        return new RuleSet(roles, updated);
    }

    private static boolean sameEndpoint(RuleEndpoint left, RuleEndpoint right) {
        return left.method().value().equals(right.method().value())
                && left.path().value().equals(right.path().value());
    }
}

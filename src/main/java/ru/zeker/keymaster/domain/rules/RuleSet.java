package ru.zeker.keymaster.domain.rules;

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

    public static RuleSet empty() {
        return new RuleSet(List.of(), List.of());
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
}

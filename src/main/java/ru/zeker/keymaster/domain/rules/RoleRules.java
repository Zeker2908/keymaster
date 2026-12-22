package ru.zeker.keymaster.domain.rules;

import java.util.Arrays;
import java.util.List;

public record RoleRules(String role, List<RuleEndpoint> rules) {

    public RoleRules {
        rules = rules == null ? List.of() : List.copyOf(rules);
    }

    public static RoleRules of(String role, RuleEndpoint... rules) {
        return new RoleRules(role, Arrays.asList(rules));
    }
}

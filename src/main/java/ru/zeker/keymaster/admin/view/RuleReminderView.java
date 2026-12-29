package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

import java.util.List;

@RegisterForReflection
public record RuleReminderView(
        String role,
        List<String> missingRules,
        String rulesUrl
) {
    public RuleReminderView {
        missingRules = missingRules == null ? List.of() : List.copyOf(missingRules);
    }
}

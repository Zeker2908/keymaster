package ru.zeker.keymaster.domain.rules;

public record RuleRow(
        long version,
        String kind,
        String roleName,
        String method,
        String path
) {
}

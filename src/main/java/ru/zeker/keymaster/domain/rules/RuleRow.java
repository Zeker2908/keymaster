package ru.zeker.keymaster.domain.rules;

public record RuleRow(
        long version,
        String kind,
        String roleName,
        String service,
        String method,
        String path
) {
}

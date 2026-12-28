package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public record RoleOption(
        String name,
        String description,
        boolean protectedRole,
        boolean admin,
        boolean account,
        boolean selected
) {
}

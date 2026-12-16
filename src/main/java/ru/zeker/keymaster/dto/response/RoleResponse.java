package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Краткая информация о роли")
public record RoleResponse(
        @Schema(description = "Имя роли", example = "projecta.user")
        String name
) {
}

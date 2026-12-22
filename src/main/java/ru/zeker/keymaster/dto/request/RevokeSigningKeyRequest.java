package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Запрос отзыва signing-ключа")
public record RevokeSigningKeyRequest(
        @Schema(description = "Создать новый ключ с немедленной активацией вместо промоушена преемника",
                defaultValue = "false")
        Boolean force
) {

    public boolean isForce() {
        return Boolean.TRUE.equals(force);
    }
}

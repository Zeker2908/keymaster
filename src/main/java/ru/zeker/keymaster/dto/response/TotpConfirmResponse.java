package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

import java.util.List;

@RegisterForReflection
@Schema(description = "TOTP включён; коды восстановления показываются один раз")
public record TotpConfirmResponse(
        @Schema(description = "Коды восстановления; каждый можно использовать один раз")
        List<String> recoveryCodes
) {
}

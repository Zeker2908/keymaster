package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@Schema(description = "Требуется второй фактор")
public record MfaChallengeResponse(
        @Schema(description = "Всегда true для этого ответа", example = "true")
        boolean mfaRequired,

        @Schema(description = "Одноразовый идентификатор challenge для второго шага")
        String challengeId,

        @Schema(description = "Время жизни challenge в секундах")
        long expiresIn
) {

    public static MfaChallengeResponse of(String challengeId, long expiresIn) {
        return new MfaChallengeResponse(true, challengeId, expiresIn);
    }
}

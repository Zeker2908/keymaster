package ru.zeker.keymaster.dto.request;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Algorithm;

import java.time.Instant;

@RegisterForReflection
@Schema(description = "Запрос создания преемника signing-ключа")
public record NewSigningKeyRequest(
        @Schema(description = "Алгоритм нового ключа; по умолчанию keymaster.signing.algorithm",
                example = "RS256")
        Algorithm algorithm,

        @Schema(description = "Момент активации нового ключа; по умолчанию через период ротации",
                example = "2026-02-01T00:00:00Z")
        Instant activateAt
) {
}

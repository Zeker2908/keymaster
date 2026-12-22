package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.key.KeyState;
import ru.zeker.keymaster.domain.key.SigningKeyView;

import java.time.Instant;

@RegisterForReflection
@Schema(description = "Метаданные signing-ключа и вычисленное состояние без ключевого материала")
public record SigningKeyResponse(
        @Schema(description = "Идентификатор ключа")
        String kid,

        @Schema(description = "Алгоритм подписи")
        Algorithm algorithm,

        @Schema(description = "Вычисленное состояние ключа на текущий момент")
        KeyState state,

        @Schema(description = "Момент публикации в JWKS")
        Instant publishAt,

        @Schema(description = "Момент начала подписи")
        Instant activateAt,

        @Schema(description = "Момент прекращения подписи")
        Instant retireAt,

        @Schema(description = "Момент удаления из JWKS")
        Instant removeAt,

        @Schema(description = "Момент отзыва")
        Instant revokedAt,

        @Schema(description = "Момент создания записи")
        Instant createdAt
) {

    public static SigningKeyResponse from(SigningKeyView view) {
        return new SigningKeyResponse(
                view.kid(),
                view.algorithm(),
                view.state(),
                view.publishAt(),
                view.activateAt(),
                view.retireAt(),
                view.removeAt(),
                view.revokedAt(),
                view.createdAt()
        );
    }
}

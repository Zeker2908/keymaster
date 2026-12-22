package ru.zeker.keymaster.domain.key;

import ru.zeker.keymaster.domain.Algorithm;

import java.time.Instant;

public record SigningKeyView(
        String kid,
        Algorithm algorithm,
        KeyState state,
        Instant publishAt,
        Instant activateAt,
        Instant retireAt,
        Instant removeAt,
        Instant revokedAt,
        Instant createdAt
) {

    public static SigningKeyView of(SigningKeyInfo info, KeyLifecycle lifecycle, Instant now) {
        return new SigningKeyView(
                info.kid(),
                info.algorithm(),
                info.stateAt(lifecycle, now),
                info.publishAt(),
                info.activateAt(),
                info.retireAt(),
                info.removeAt(),
                info.revokedAt(),
                info.createdAt()
        );
    }

    public static SigningKeyView of(SigningKeyInfo info, KeyState state) {
        return new SigningKeyView(
                info.kid(),
                info.algorithm(),
                state,
                info.publishAt(),
                info.activateAt(),
                info.retireAt(),
                info.removeAt(),
                info.revokedAt(),
                info.createdAt()
        );
    }
}

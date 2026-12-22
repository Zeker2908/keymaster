package ru.zeker.keymaster.domain.key;

import io.quarkus.runtime.annotations.RegisterForReflection;
import ru.zeker.keymaster.domain.Algorithm;

import java.time.Instant;

@RegisterForReflection
public record SigningKeyInfo(
        String kid,
        Algorithm algorithm,
        Instant publishAt,
        Instant activateAt,
        Instant retireAt,
        Instant removeAt,
        Instant revokedAt,
        Instant createdAt
) {

    public KeyTimeline timeline() {
        return new KeyTimeline(publishAt, activateAt, retireAt, removeAt, revokedAt);
    }

    public KeyState stateAt(KeyLifecycle lifecycle, Instant now) {
        return lifecycle.stateAt(timeline(), now);
    }
}

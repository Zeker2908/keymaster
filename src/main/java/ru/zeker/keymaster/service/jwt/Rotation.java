package ru.zeker.keymaster.service.jwt;

import java.util.UUID;

public sealed interface Rotation {

    record Rotated(
            String newToken,
            UUID principalId,
            UUID sessionId
    ) implements Rotation {
    }

    record Reused(
            UUID sessionId,
            UUID principalId
    ) implements Rotation {
    }

    record Invalid() implements Rotation {
    }
}

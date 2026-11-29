package ru.zeker.keymaster.domain.key;

import io.quarkus.runtime.annotations.RegisterForReflection;
import ru.zeker.keymaster.domain.Algorithm;

@RegisterForReflection
public record SigningKeyMetadata(
        String kid,
        Algorithm algorithm
) {
}

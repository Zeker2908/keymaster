package ru.zeker.keymaster.domain.key;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public record MasterKeyReencryptionResult(
        int reencrypted,
        int failed,
        long remaining
) {
}

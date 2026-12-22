package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import ru.zeker.keymaster.domain.Algorithm;

import java.util.List;

@ConfigMapping(prefix = "keymaster.signing")
public interface SigningConfig {

    @NotNull
    Algorithm algorithm();

    @NotEmpty
    List<Algorithm> allowedAlgorithms();

    default boolean isAllowed(Algorithm algorithm) {
        return algorithm != null && allowedAlgorithms().contains(algorithm);
    }
}

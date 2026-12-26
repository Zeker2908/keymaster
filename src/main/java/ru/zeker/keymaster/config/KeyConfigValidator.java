package ru.zeker.keymaster.config;

import io.quarkus.runtime.Startup;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.key.KeyLifecycle;

import java.time.Duration;

@Startup
@ApplicationScoped
public class KeyConfigValidator {

    public KeyConfigValidator(SigningConfig signingConfig, KeysConfig keysConfig) {
        validate(signingConfig, keysConfig);
    }

    public static void validate(SigningConfig signingConfig, KeysConfig keysConfig) {
        Algorithm algorithm = signingConfig.algorithm();
        if (algorithm == null || !signingConfig.isAllowed(algorithm)) {
            throw new IllegalStateException(
                    "keymaster.signing.algorithm (" + algorithm
                            + ") must be present in keymaster.signing.allowed-algorithms ("
                            + signingConfig.allowedAlgorithms() + ")");
        }

        KeyLifecycle lifecycle = new KeyLifecycle(
                requireDuration(keysConfig.jwksPollInterval(), "keymaster.keys.jwks-poll-interval"),
                requireDuration(keysConfig.leeway(), "keymaster.keys.leeway"),
                requireDuration(keysConfig.maxAccessTtl(), "keymaster.keys.max-access-ttl")
        );

        Duration rotationPeriod = requireDuration(
                keysConfig.rotationPeriod(), "keymaster.keys.rotation-period");
        Duration minimumRotationPeriod = lifecycle.publishLead()
                .plus(lifecycle.removeDelay())
                .multipliedBy(2);
        if (rotationPeriod.compareTo(minimumRotationPeriod) < 0) {
            throw new IllegalStateException(
                    "keymaster.keys.rotation-period (" + rotationPeriod
                            + ") must be at least 2 * (publishLead + removeDelay) = "
                            + minimumRotationPeriod);
        }

        Duration rotationTolerance = requireDuration(
                keysConfig.rotationTolerance(), "keymaster.keys.rotation-tolerance");
        if (rotationTolerance.isZero() || rotationTolerance.isNegative()) {
            throw new IllegalStateException(
                    "keymaster.keys.rotation-tolerance (" + rotationTolerance + ") must be positive");
        }
        if (rotationTolerance.compareTo(rotationPeriod) >= 0) {
            throw new IllegalStateException(
                    "keymaster.keys.rotation-tolerance (" + rotationTolerance
                            + ") must be less than keymaster.keys.rotation-period ("
                            + rotationPeriod + ")");
        }

        Duration rotationCheckInterval = requireDuration(
                keysConfig.rotationCheckInterval(), "keymaster.keys.rotation-check-interval");
        if (rotationCheckInterval.isZero() || rotationCheckInterval.isNegative()) {
            throw new IllegalStateException(
                    "keymaster.keys.rotation-check-interval (" + rotationCheckInterval + ") must be positive");
        }

        Duration retention = requireDuration(
                keysConfig.retention(), "keymaster.keys.retention");
        if (retention.isZero() || retention.isNegative()) {
            throw new IllegalStateException(
                    "keymaster.keys.retention (" + retention + ") must be positive");
        }

        Duration purgeInterval = requireDuration(
                keysConfig.purgeInterval(), "keymaster.keys.purge-interval");
        if (purgeInterval.isZero() || purgeInterval.isNegative()) {
            throw new IllegalStateException(
                    "keymaster.keys.purge-interval (" + purgeInterval + ") must be positive");
        }

        Duration purgeInitialDelay = requireDuration(
                keysConfig.purgeInitialDelay(), "keymaster.keys.purge-initial-delay");
        if (purgeInitialDelay.isNegative()) {
            throw new IllegalStateException(
                    "keymaster.keys.purge-initial-delay (" + purgeInitialDelay + ") must not be negative");
        }

        Duration reencryptInterval = requireDuration(
                keysConfig.masterKeyReencryptInterval(), "keymaster.keys.master-key-reencrypt-interval");
        if (reencryptInterval.isZero() || reencryptInterval.isNegative()) {
            throw new IllegalStateException(
                    "keymaster.keys.master-key-reencrypt-interval (" + reencryptInterval + ") must be positive");
        }

        Duration reencryptInitialDelay = requireDuration(
                keysConfig.masterKeyReencryptInitialDelay(),
                "keymaster.keys.master-key-reencrypt-initial-delay");
        if (reencryptInitialDelay.isNegative()) {
            throw new IllegalStateException(
                    "keymaster.keys.master-key-reencrypt-initial-delay (" + reencryptInitialDelay
                            + ") must not be negative");
        }
    }

    private static Duration requireDuration(Duration value, String property) {
        if (value == null) {
            throw new IllegalStateException(property + " must be configured");
        }
        return value;
    }
}

package ru.zeker.keymaster.config;

import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.domain.Algorithm;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class KeyConfigValidatorTest {

    private static final Duration POLL = Duration.ofSeconds(5);
    private static final Duration LEEWAY = Duration.ofSeconds(2);
    private static final Duration MAX_TTL = Duration.ofSeconds(10);

    private static final Duration MIN_ROTATION_PERIOD = Duration.ofSeconds(54);
    private static final Duration VALID_TOLERANCE = Duration.ofSeconds(5);

    @Test
    void acceptsValidSigningKeyConfiguration() {
        assertDoesNotThrow(() -> KeyConfigValidator.validate(
                signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                keys(MIN_ROTATION_PERIOD, VALID_TOLERANCE, Duration.ofMinutes(1))
        ));
    }

    @Test
    void rejectsDefaultAlgorithmOutsideAllowedList() {
        IllegalStateException failure = assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS512, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD, VALID_TOLERANCE, Duration.ofMinutes(1))
                ));
        assertTrue(failure.getMessage().contains("allowed-algorithms"));
    }

    @Test
    void rejectsRotationPeriodShorterThanTwoLifecycleRanges() {
        IllegalStateException failure = assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD.minusSeconds(1), VALID_TOLERANCE, Duration.ofMinutes(1))
                ));
        assertTrue(failure.getMessage().contains("rotation-period"));
    }

    @Test
    void rejectsNonPositiveRotationTolerance() {
        assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD, Duration.ZERO, Duration.ofMinutes(1))
                ));
        assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD, Duration.ofSeconds(-1), Duration.ofMinutes(1))
                ));
    }

    @Test
    void rejectsRotationToleranceNotLessThanRotationPeriod() {
        assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD, MIN_ROTATION_PERIOD, Duration.ofMinutes(1))
                ));
        IllegalStateException failure = assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD, MIN_ROTATION_PERIOD.plusSeconds(1), Duration.ofMinutes(1))
                ));
        assertTrue(failure.getMessage().contains("rotation-tolerance"));
    }

    @Test
    void rejectsNonPositiveRotationCheckInterval() {
        assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD, VALID_TOLERANCE, Duration.ZERO)
                ));
        assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        keys(MIN_ROTATION_PERIOD, VALID_TOLERANCE, Duration.ofSeconds(-1))
                ));
    }

    @Test
    void rejectsNonPositiveRetentionAndPurgeInterval() {
        KeysConfig zeroRetention = keys(MIN_ROTATION_PERIOD, VALID_TOLERANCE, Duration.ofMinutes(1));
        when(zeroRetention.retention()).thenReturn(Duration.ZERO);
        IllegalStateException retentionFailure = assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        zeroRetention
                ));
        assertTrue(retentionFailure.getMessage().contains("retention"));

        KeysConfig zeroPurgeInterval = keys(MIN_ROTATION_PERIOD, VALID_TOLERANCE, Duration.ofMinutes(1));
        when(zeroPurgeInterval.purgeInterval()).thenReturn(Duration.ZERO);
        IllegalStateException intervalFailure = assertThrows(IllegalStateException.class, () ->
                KeyConfigValidator.validate(
                        signing(Algorithm.RS256, List.of(Algorithm.RS256)),
                        zeroPurgeInterval
                ));
        assertTrue(intervalFailure.getMessage().contains("purge-interval"));
    }

    private static SigningConfig signing(Algorithm algorithm, List<Algorithm> allowed) {
        SigningConfig config = mock(SigningConfig.class);
        when(config.algorithm()).thenReturn(algorithm);
        when(config.allowedAlgorithms()).thenReturn(allowed);
        when(config.isAllowed(algorithm)).thenReturn(allowed.contains(algorithm));
        return config;
    }

    private static KeysConfig keys(Duration rotationPeriod, Duration tolerance, Duration checkInterval) {
        KeysConfig config = mock(KeysConfig.class);
        when(config.jwksPollInterval()).thenReturn(POLL);
        when(config.leeway()).thenReturn(LEEWAY);
        when(config.maxAccessTtl()).thenReturn(MAX_TTL);
        when(config.rotationPeriod()).thenReturn(rotationPeriod);
        when(config.rotationTolerance()).thenReturn(tolerance);
        when(config.rotationCheckInterval()).thenReturn(checkInterval);
        when(config.retention()).thenReturn(Duration.ofDays(30));
        when(config.purgeInterval()).thenReturn(Duration.ofHours(1));
        when(config.purgeInitialDelay()).thenReturn(Duration.ofMinutes(1));
        when(config.masterKeyReencryptInterval()).thenReturn(Duration.ofMinutes(1));
        when(config.masterKeyReencryptInitialDelay()).thenReturn(Duration.ofSeconds(30));
        return config;
    }
}

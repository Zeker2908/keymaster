package ru.zeker.keymaster.domain.key;

import ru.zeker.keymaster.config.KeysConfig;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

public final class RotationPlanner {

    private final Clock clock;
    private final KeyLifecycle lifecycle;
    private final Duration rotationPeriod;
    private final Duration rotationTolerance;

    public RotationPlanner(KeysConfig config, KeyLifecycle lifecycle, Clock clock) {
        this(clock, lifecycle, config.rotationPeriod(), config.rotationTolerance());
    }

    public RotationPlanner(Clock clock, KeyLifecycle lifecycle,
                           Duration rotationPeriod, Duration rotationTolerance) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.lifecycle = Objects.requireNonNull(lifecycle, "lifecycle");
        this.rotationPeriod = requirePositive(rotationPeriod, "rotationPeriod");
        this.rotationTolerance = requireNonNegative(rotationTolerance, "rotationTolerance");
    }

    public Plan plan(List<SigningKeyInfo> keys) {
        return plan(keys, clock.instant());
    }

    public Plan plan(List<SigningKeyInfo> keys, Instant now) {
        Objects.requireNonNull(keys, "keys");
        Objects.requireNonNull(now, "now");

        SigningKeyInfo active = findActive(keys, now);

        if (active == null) {
            SigningKeyInfo planned = keys.stream()
                    .filter(key -> key.stateAt(lifecycle, now) == KeyState.PLANNED)
                    .min(Comparator.comparing(SigningKeyInfo::activateAt)
                            .thenComparing(SigningKeyInfo::kid))
                    .orElse(null);
            if (planned != null) {

                return new Plan(new PromoteSuccessor(planned.kid(), now), false, null, null, null, now);
            }
            return new Plan(new EmergencyKey(now, now), false, null, null, null, now);
        }

        Instant staleAfter = active.activateAt().plus(rotationPeriod).plus(rotationTolerance);
        boolean keyTooOld = now.isAfter(staleAfter);

        SigningKeyInfo successor = keys.stream()
                .filter(key -> !key.kid().equals(active.kid()))
                .filter(key -> {
                    KeyState state = key.stateAt(lifecycle, now);
                    return state == KeyState.PLANNED || state == KeyState.PENDING;
                })
                .min(Comparator.comparing(SigningKeyInfo::activateAt)
                        .thenComparing(SigningKeyInfo::publishAt)
                        .thenComparing(SigningKeyInfo::kid))
                .orElse(null);

        if (successor != null) {
            Instant expectedRetireAt = successor.activateAt();
            Instant expectedRemoveAt = expectedRetireAt.plus(lifecycle.removeDelay());

            if (!Objects.equals(active.retireAt(), expectedRetireAt)
                    || !Objects.equals(active.removeAt(), expectedRemoveAt)) {
                return new Plan(
                        new RepairCurrent(active.kid(), expectedRetireAt, expectedRemoveAt),
                        keyTooOld,
                        active.kid(),
                        active.activateAt(),
                        expectedRetireAt,
                        successor.activateAt()
                );
            }

            return new Plan(
                    new NoAction(),
                    keyTooOld,
                    active.kid(),
                    active.activateAt(),
                    expectedRetireAt,
                    successor.activateAt()
            );
        }

        Instant publishAt = now;
        Instant targetActivateAt = active.activateAt().plus(rotationPeriod);
        Instant earliestActivateAt = publishAt.plus(lifecycle.publishLead());
        Instant activateAt = targetActivateAt.isAfter(earliestActivateAt)
                ? targetActivateAt
                : earliestActivateAt;
        Instant retireAt = activateAt;
        Instant removeAt = retireAt.plus(lifecycle.removeDelay());

        return new Plan(
                new CreateSuccessor(active.kid(), publishAt, activateAt, retireAt, removeAt),
                keyTooOld,
                active.kid(),
                active.activateAt(),
                retireAt,
                activateAt
        );
    }

    private SigningKeyInfo findActive(List<SigningKeyInfo> keys, Instant now) {
        return keys.stream()
                .filter(key -> key.stateAt(lifecycle, now) == KeyState.ACTIVE)
                .max(Comparator.comparing(SigningKeyInfo::activateAt)
                        .thenComparing(SigningKeyInfo::kid))
                .orElse(null);
    }

    private static Duration requirePositive(Duration value, String name) {
        Objects.requireNonNull(value, name + " must not be null");
        if (value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(name + " must be positive");
        }
        return value;
    }

    private static Duration requireNonNegative(Duration value, String name) {
        Objects.requireNonNull(value, name + " must not be null");
        if (value.isNegative()) {
            throw new IllegalArgumentException(name + " must not be negative");
        }
        return value;
    }

    public sealed interface Action permits NoAction, CreateSuccessor, RepairCurrent, EmergencyKey,
            PromoteSuccessor {
    }

    public record NoAction() implements Action {
    }

    public record CreateSuccessor(
            String currentKid,
            Instant publishAt,
            Instant activateAt,
            Instant retireAt,
            Instant removeAt
    ) implements Action {
    }

    public record RepairCurrent(
            String kid,
            Instant retireAt,
            Instant removeAt
    ) implements Action {
    }

    public record EmergencyKey(Instant publishAt, Instant activateAt) implements Action {
    }

    public record PromoteSuccessor(String kid, Instant activateAt) implements Action {
    }

    public record Plan(
            Action action,
            boolean keyTooOld,
            String activeKid,
            Instant activeSince,
            Instant activeRetireAt,
            Instant nextActivateAt
    ) {
        public Plan(Action action, boolean keyTooOld, String activeKid, Instant activeSince) {
            this(action, keyTooOld, activeKid, activeSince, null, null);
        }

        public boolean hasAction() {
            return !(action instanceof NoAction);
        }
    }
}

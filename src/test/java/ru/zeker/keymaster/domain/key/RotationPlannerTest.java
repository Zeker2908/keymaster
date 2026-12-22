package ru.zeker.keymaster.domain.key;

import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.domain.Algorithm;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RotationPlannerTest {

    private static final Duration POLL = Duration.ofSeconds(30);
    private static final Duration LEEWAY = Duration.ofSeconds(10);
    private static final Duration MAX_TTL = Duration.ofMinutes(10);
    private static final Duration PERIOD = Duration.ofDays(30);
    private static final Duration TOLERANCE = Duration.ofDays(1);
    private static final KeyLifecycle LIFECYCLE = new KeyLifecycle(POLL, LEEWAY, MAX_TTL);

    private static final Instant NOW = Instant.parse("2026-03-01T00:00:00Z");

    private final RotationPlanner planner = new RotationPlanner(
            Clock.fixed(NOW, ZoneOffset.UTC), LIFECYCLE, PERIOD, TOLERANCE);

    @Test
    void createsEmergencyKeyWhenThereIsNoActiveKey() {
        RotationPlanner.Plan empty = planner.plan(List.of());
        RotationPlanner.EmergencyKey fromEmpty = assertInstanceOf(
                RotationPlanner.EmergencyKey.class, empty.action());
        assertEquals(NOW, fromEmpty.publishAt());
        assertEquals(NOW, fromEmpty.activateAt());
        assertTrue(empty.hasAction());

        RotationPlanner.Plan revokedOnly = planner.plan(List.of(
                key("old", NOW.minus(Duration.ofDays(3)), NOW.minus(Duration.ofDays(2)),
                        NOW.minus(Duration.ofDays(1)), NOW.minus(Duration.ofDays(1))
                )
        ));
        assertInstanceOf(RotationPlanner.EmergencyKey.class, revokedOnly.action());
    }

    @Test
    void promotesPublishedPlannedKeyWhenThereIsNoActiveKey() {
        Instant activateAt = NOW.plus(Duration.ofMinutes(5));
        SigningKeyInfo planned = key(
                "planned",
                NOW.minusSeconds(1),
                activateAt,
                null,
                null
        );

        RotationPlanner.Plan plan = planner.plan(List.of(planned));

        RotationPlanner.PromoteSuccessor promote = assertInstanceOf(
                RotationPlanner.PromoteSuccessor.class, plan.action());
        assertEquals("planned", promote.kid());
        assertEquals(NOW, promote.activateAt());
        assertTrue(plan.hasAction());
        assertFalse(plan.keyTooOld());
        assertNull(plan.activeKid());
    }

    @Test
    void createsEmergencyKeyWhenOnlyPendingKeyExists() {
        SigningKeyInfo pending = key(
                "pending",
                NOW.plus(Duration.ofMinutes(5)),
                NOW.plus(Duration.ofMinutes(15)),
                null,
                null
        );

        RotationPlanner.Plan plan = planner.plan(List.of(pending));

        assertInstanceOf(RotationPlanner.EmergencyKey.class, plan.action());
        assertTrue(plan.hasAction());
    }

    @Test
    void promotesEarliestPublishedPlannedKeyWhenSeveralAreWaiting() {
        SigningKeyInfo later = key(
                "later",
                NOW.minusSeconds(1),
                NOW.plus(Duration.ofMinutes(10)),
                null,
                null
        );
        SigningKeyInfo earlier = key(
                "earlier",
                NOW.minusSeconds(1),
                NOW.plus(Duration.ofMinutes(5)),
                null,
                null
        );

        RotationPlanner.Plan plan = planner.plan(List.of(later, earlier));

        RotationPlanner.PromoteSuccessor promote = assertInstanceOf(
                RotationPlanner.PromoteSuccessor.class, plan.action());
        assertEquals("earlier", promote.kid());
    }

    @Test
    void createsSuccessorImmediatelyAfterActivationForNextPeriod() {
        Instant activateAt = NOW.minus(Duration.ofMinutes(1));
        SigningKeyInfo active = key("active", activateAt, activateAt, null, null);

        RotationPlanner.Plan plan = planner.plan(List.of(active));

        RotationPlanner.CreateSuccessor create = assertInstanceOf(
                RotationPlanner.CreateSuccessor.class, plan.action());
        assertEquals("active", create.currentKid());
        assertEquals(NOW, create.publishAt());
        assertEquals(activateAt.plus(PERIOD), create.activateAt());
        assertEquals(create.activateAt(), create.retireAt());
        assertEquals(create.activateAt().plus(LIFECYCLE.removeDelay()), create.removeAt());
        assertEquals(create.activateAt(), plan.activeRetireAt());
        assertEquals(create.activateAt(), plan.nextActivateAt());
        assertFalse(plan.keyTooOld());
    }

    @Test
    void noOpWhenActiveAndSuccessorAreScheduledCorrectly() {
        Instant activeAt = NOW.minus(Duration.ofDays(5));
        Instant successorAt = activeAt.plus(PERIOD);
        SigningKeyInfo active = key(
                "active",
                activeAt.minus(LIFECYCLE.publishLead()),
                activeAt,
                successorAt,
                successorAt.plus(LIFECYCLE.removeDelay())
        );
        SigningKeyInfo successor = key(
                "successor",
                NOW.minus(Duration.ofDays(1)),
                successorAt,
                null,
                null
        );

        RotationPlanner.Plan plan = planner.plan(List.of(active, successor));

        assertInstanceOf(RotationPlanner.NoAction.class, plan.action());
        assertFalse(plan.hasAction());
        assertFalse(plan.keyTooOld());
        assertEquals("active", plan.activeKid());
        assertEquals(activeAt, plan.activeSince());
        assertEquals(successorAt, plan.activeRetireAt());
        assertEquals(successorAt, plan.nextActivateAt());
    }

    @Test
    void repairsCurrentKeyScheduleWhenSuccessorExistsButCurrentMarksDrift() {
        Instant activeAt = NOW.minus(Duration.ofDays(5));
        Instant successorAt = activeAt.plus(PERIOD);
        SigningKeyInfo active = key(
                "active",
                activeAt.minus(LIFECYCLE.publishLead()),
                activeAt,
                successorAt.plus(Duration.ofHours(1)),
                successorAt.plus(Duration.ofHours(2))
        );
        SigningKeyInfo successor = key(
                "successor",
                NOW.minus(Duration.ofDays(1)),
                successorAt,
                null,
                null
        );

        RotationPlanner.Plan plan = planner.plan(List.of(active, successor));

        RotationPlanner.RepairCurrent repair = assertInstanceOf(
                RotationPlanner.RepairCurrent.class, plan.action());
        assertEquals("active", repair.kid());
        assertEquals(successorAt, repair.retireAt());
        assertEquals(successorAt.plus(LIFECYCLE.removeDelay()), repair.removeAt());
    }

    @Test
    void delayedTickStillProducesValidFutureActivation() {
        Instant activeAt = NOW.minus(PERIOD).plus(Duration.ofMinutes(30));
        SigningKeyInfo active = key("active", activeAt, activeAt, null, null);

        RotationPlanner.Plan plan = planner.plan(List.of(active));

        RotationPlanner.CreateSuccessor create = assertInstanceOf(
                RotationPlanner.CreateSuccessor.class, plan.action());
        assertEquals(activeAt.plus(PERIOD), create.activateAt());
        assertEquals(NOW, create.publishAt());

        Instant later = NOW.plus(Duration.ofMinutes(50));
        RotationPlanner.Plan late = planner.plan(List.of(active), later);
        RotationPlanner.CreateSuccessor lateCreate = assertInstanceOf(
                RotationPlanner.CreateSuccessor.class, late.action());
        assertEquals(later.plus(LIFECYCLE.publishLead()), lateCreate.activateAt());
        assertTrue(lateCreate.activateAt().isAfter(later));
    }

    @Test
    void reportsAgingWhenActiveKeyExceedsPeriodPlusTolerance() {
        Instant activeAt = NOW.minus(PERIOD).minus(TOLERANCE).minusSeconds(1);
        SigningKeyInfo active = key("active", activeAt, activeAt, null, null);

        RotationPlanner.Plan plan = planner.plan(List.of(active));

        assertTrue(plan.keyTooOld());
        RotationPlanner.CreateSuccessor create = assertInstanceOf(
                RotationPlanner.CreateSuccessor.class, plan.action());
        assertEquals(NOW.plus(LIFECYCLE.publishLead()), create.activateAt());
    }

    @Test
    void keyExactlyAtToleranceBoundaryIsNotYetTooOld() {
        Instant activeAt = NOW.minus(PERIOD).minus(TOLERANCE);
        SigningKeyInfo active = key("active", activeAt, activeAt, null, null);

        assertFalse(planner.plan(List.of(active)).keyTooOld());
    }

    @Test
    void repairsShortPublishLeadByMovingActivationLater() {
        Instant activeAt = NOW.minus(Duration.ofDays(1));
        SigningKeyInfo active = key("active", activeAt, activeAt, null, null);

        RotationPlanner.Plan plan = planner.plan(List.of(active));

        RotationPlanner.CreateSuccessor create = assertInstanceOf(
                RotationPlanner.CreateSuccessor.class, plan.action());
        assertTrue(!create.activateAt().isBefore(NOW.plus(LIFECYCLE.publishLead())));
        KeyTimeline timeline = new KeyTimeline(create.publishAt(), create.activateAt(), null, null, null);
        LIFECYCLE.validate(timeline, false);
    }

    @Test
    void rejectsInvalidDurations() {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        assertThrows(NullPointerException.class,
                () -> new RotationPlanner(clock, LIFECYCLE, null, TOLERANCE));
        assertThrows(IllegalArgumentException.class,
                () -> new RotationPlanner(clock, LIFECYCLE, Duration.ZERO, TOLERANCE));
        assertThrows(IllegalArgumentException.class,
                () -> new RotationPlanner(clock, LIFECYCLE, PERIOD, Duration.ofSeconds(-1)));
    }

    private static SigningKeyInfo key(
            String kid,
            Instant publishAt,
            Instant activateAt,
            Instant retireAt,
            Instant removeAt
    ) {
        return key(kid, publishAt, activateAt, retireAt, removeAt, null);
    }

    private static SigningKeyInfo key(
            String kid,
            Instant publishAt,
            Instant activateAt,
            Instant retireAt,
            Instant removeAt,
            Instant revokedAt
    ) {
        return new SigningKeyInfo(
                kid,
                Algorithm.RS256,
                publishAt,
                activateAt,
                retireAt,
                removeAt,
                revokedAt,
                publishAt
        );
    }
}

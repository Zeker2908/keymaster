package ru.zeker.keymaster.domain.key;

import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.domain.Algorithm;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RotationPlannerSimulationTest {

    private static final Duration POLL = Duration.ofSeconds(5);
    private static final Duration LEEWAY = Duration.ofSeconds(2);
    private static final Duration MAX_TTL = Duration.ofSeconds(10);
    private static final Duration PERIOD = Duration.ofDays(30);
    private static final Duration TOLERANCE = Duration.ofDays(1);
    private static final Duration PHASE_STEP = Duration.ofSeconds(1);

    private static final KeyLifecycle LIFECYCLE = new KeyLifecycle(POLL, LEEWAY, MAX_TTL);
    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");

    @Test
    void plannerProducesValidTimelinesOverMultiplePeriodsWithMissedTicks() {
        MutableClock clock = new MutableClock(START);
        RotationPlanner planner = new RotationPlanner(clock, LIFECYCLE, PERIOD, TOLERANCE);
        List<SimKey> keys = new ArrayList<>();
        keys.add(new SimKey("k0", new KeyTimeline(START, START, null, null, null)));

        clock.set(START);
        RotationPlanner.CreateSuccessor first = assertInstanceOf(
                RotationPlanner.CreateSuccessor.class,
                planner.plan(infos(keys), START).action());
        assertEquals(START.plus(PERIOD), first.activateAt());
        tick(planner, clock, keys, START);
        assertEquals(2, keys.size());

        Instant missedActivationTick = START.plus(PERIOD).plus(Duration.ofHours(2));
        tick(planner, clock, keys, missedActivationTick);
        assertEquals(3, keys.size());

        Instant lateTick = START.plus(PERIOD.multipliedBy(3)).minus(Duration.ofSeconds(5));
        tick(planner, clock, keys, lateTick);
        assertEquals(4, keys.size());
        SimKey delayed = keys.get(3);
        assertEquals(lateTick.plus(LIFECYCLE.publishLead()), delayed.timeline().activateAt());
        assertEquals(delayed.timeline().activateAt(),
                keys.get(2).timeline().retireAt());

        Instant afterDelayedActivation = delayed.timeline().activateAt().plus(Duration.ofHours(1));
        tick(planner, clock, keys, afterDelayedActivation);
        assertEquals(5, keys.size());

        int beforeNoop = keys.size();
        RotationPlanner.Plan noop = planner.plan(infos(keys), afterDelayedActivation.plusSeconds(30));
        assertInstanceOf(RotationPlanner.NoAction.class, noop.action());
        assertEquals(beforeNoop, keys.size());

        assertValidTimelines(keys);
        assertScheduleInvariants(keys);
        assertGatewaySeesSigningKeys(keys);
    }

    private static void tick(RotationPlanner planner, MutableClock clock,
                             List<SimKey> keys, Instant now) {
        clock.set(now);
        RotationPlanner.Plan plan = planner.plan(infos(keys), now);
        assertTrue(plan.hasAction(), () -> "expected action at " + now + " but got no-op");
        assertFalse(plan.keyTooOld(), () -> "key unexpectedly too old at " + now);

        RotationPlanner.Action action = plan.action();
        if (action instanceof RotationPlanner.CreateSuccessor create) {
            replaceKey(keys, create.currentKid(), new SimKey(
                    create.currentKid(),
                    new KeyTimeline(
                            key(keys, create.currentKid()).timeline().publishAt(),
                            key(keys, create.currentKid()).timeline().activateAt(),
                            create.retireAt(),
                            create.removeAt(),
                            null
                    )
            ));
            keys.add(new SimKey("k" + keys.size(), new KeyTimeline(
                    create.publishAt(), create.activateAt(), null, null, null)));
        } else {
            throw new AssertionError("unexpected action: " + action);
        }
    }

    private static void assertValidTimelines(List<SimKey> keys) {
        for (SimKey key : keys) {
            KeyTimeline timeline = key.timeline();
            LIFECYCLE.validate(timeline, key.kid().equals("k0"));
            assertNotNull(timeline.publishAt());
            assertNotNull(timeline.activateAt());
        }

        for (int i = 1; i < keys.size(); i++) {
            SimKey previous = keys.get(i - 1);
            SimKey next = keys.get(i);
            assertEquals(next.timeline().activateAt(), previous.timeline().retireAt(),
                    "adjacent keys must have retirement equal to next activation");
            assertNotNull(previous.timeline().removeAt());
            assertEquals(previous.timeline().retireAt().plus(LIFECYCLE.removeDelay()),
                    previous.timeline().removeAt());
        }
    }

    private static void assertScheduleInvariants(List<SimKey> keys) {
        Instant end = keys.stream()
                .map(key -> key.timeline().removeAt())
                .filter(Objects::nonNull)
                .max(Comparator.naturalOrder())
                .orElse(START)
                .plus(MAX_TTL)
                .plus(LEEWAY);

        Set<Instant> samples = new TreeSet<>();
        samples.add(START);
        samples.add(end);
        for (SimKey key : keys) {
            KeyTimeline t = key.timeline();
            List<Instant> marks = new ArrayList<>();
            marks.add(t.publishAt());
            marks.add(t.activateAt());
            if (t.retireAt() != null) {
                marks.add(t.retireAt());
            }
            if (t.removeAt() != null) {
                marks.add(t.removeAt());
            }
            for (Instant mark : marks) {
                if (mark.isAfter(START) && mark.isBefore(end)) {
                    samples.add(mark.minusNanos(1));
                    samples.add(mark);
                }
            }
        }

        for (Instant at : samples) {
            long active = keys.stream()
                    .filter(key -> LIFECYCLE.stateAt(key.timeline(), at) == KeyState.ACTIVE)
                    .count();
            assertEquals(1, active, () -> "expected exactly one ACTIVE key at " + at);

            List<String> published = keys.stream()
                    .filter(key -> LIFECYCLE.isPublished(LIFECYCLE.stateAt(key.timeline(), at)))
                    .map(SimKey::kid)
                    .toList();
            assertFalse(published.isEmpty(), () -> "no published keys at " + at);
        }
    }

    private static void assertGatewaySeesSigningKeys(List<SimKey> keys) {
        for (int i = 1; i < keys.size(); i++) {
            SimKey oldKey = keys.get(i - 1);
            SimKey newKey = keys.get(i);
            Instant switchAt = newKey.timeline().activateAt();
            assertEquals(switchAt, oldKey.timeline().retireAt());

            for (Duration phase = Duration.ZERO;
                    phase.compareTo(POLL) < 0;
                    phase = phase.plus(PHASE_STEP)) {
                List<Instant> polls = pollSchedule(switchAt, phase);
                List<Set<String>> snapshots = polls.stream()
                        .map(at -> snapshotAt(keys, at))
                        .toList();

                assertTokenVisible(keys, polls, snapshots, oldKey, switchAt.minusMillis(500), phase);
                assertTokenVisible(keys, polls, snapshots, newKey, switchAt.plusMillis(500), phase);
            }
        }
    }

    private static void assertTokenVisible(
            List<SimKey> keys,
            List<Instant> polls,
            List<Set<String>> snapshots,
            SimKey signer,
            Instant issuedAt,
            Duration phase
    ) {
        assertEquals(KeyState.ACTIVE, LIFECYCLE.stateAt(signer.timeline(), issuedAt),
                () -> "signer " + signer.kid() + " must be ACTIVE at issuance " + issuedAt);

        Instant verifyUntil = issuedAt.plus(MAX_TTL).plus(LEEWAY);
        int lastBeforeIssue = lastPollIndex(polls, issuedAt);
        assertTrue(snapshots.get(lastBeforeIssue).contains(signer.kid()),
                () -> "baseline snapshot missing signer " + signer.kid());

        for (int i = lastBeforeIssue + 1; i < polls.size() && !polls.get(i).isAfter(verifyUntil); i++) {
            Instant verifyAt = polls.get(i);
            final int pollIndex = i;
            assertTrue(snapshots.get(i).contains(signer.kid()),
                    () -> "key " + signer.kid() + " missing at " + verifyAt
                            + " for token issued at " + issuedAt + " (phase " + phase + ")");

            if (i > 0) {
                assertTrue(snapshots.get(i - 1).contains(signer.kid()),
                        () -> "key " + signer.kid() + " missing when poll #" + pollIndex
                                + " fails for token issued at " + issuedAt
                                + ", verified at " + verifyAt);
            }
        }
    }

    private static List<Instant> pollSchedule(Instant switchAt, Duration phase) {
        Instant first = switchAt.minus(LIFECYCLE.publishLead()).minus(POLL.multipliedBy(3));
        Instant last = switchAt.plus(LIFECYCLE.removeDelay()).plus(MAX_TTL).plus(LEEWAY).plus(POLL);
        List<Instant> polls = new ArrayList<>();
        for (Instant at = first.plus(phase); !at.isAfter(last); at = at.plus(POLL)) {
            polls.add(at);
        }
        return polls;
    }

    private static Set<String> snapshotAt(List<SimKey> keys, Instant at) {
        Set<String> result = new LinkedHashSet<>();
        for (SimKey key : keys) {
            if (LIFECYCLE.isPublished(LIFECYCLE.stateAt(key.timeline(), at))) {
                result.add(key.kid());
            }
        }
        assertFalse(result.isEmpty(), () -> "empty gateway snapshot at " + at);
        return Set.copyOf(result);
    }

    private static int lastPollIndex(List<Instant> polls, Instant at) {
        int last = -1;
        for (int i = 0; i < polls.size() && !polls.get(i).isAfter(at); i++) {
            last = i;
        }
        return last;
    }

    private static List<SigningKeyInfo> infos(List<SimKey> keys) {
        return keys.stream()
                .map(key -> new SigningKeyInfo(
                        key.kid(),
                        Algorithm.RS256,
                        key.timeline().publishAt(),
                        key.timeline().activateAt(),
                        key.timeline().retireAt(),
                        key.timeline().removeAt(),
                        key.timeline().revokedAt(),
                        key.timeline().publishAt()
                ))
                .toList();
    }

    private static SimKey key(List<SimKey> keys, String kid) {
        return keys.stream()
                .filter(key -> key.kid().equals(kid))
                .findFirst()
                .orElseThrow();
    }

    private static void replaceKey(List<SimKey> keys, String kid, SimKey replacement) {
        for (int i = 0; i < keys.size(); i++) {
            if (keys.get(i).kid().equals(kid)) {
                keys.set(i, replacement);
                return;
            }
        }
        throw new AssertionError("unknown key " + kid);
    }

    private record SimKey(String kid, KeyTimeline timeline) {
    }

    private static final class MutableClock extends Clock {

        private Instant instant;

        private MutableClock(Instant instant) {
            this.instant = instant;
        }

        void set(Instant instant) {
            this.instant = instant;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }
}

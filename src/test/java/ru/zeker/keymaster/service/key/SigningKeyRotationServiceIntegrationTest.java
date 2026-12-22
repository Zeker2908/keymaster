package ru.zeker.keymaster.service.key;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import io.quarkus.hibernate.reactive.panache.Panache;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.mutiny.sqlclient.Tuple;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.key.KeyHeader;
import ru.zeker.keymaster.domain.key.KeyState;
import ru.zeker.keymaster.domain.key.SigningKeyData;
import ru.zeker.keymaster.domain.key.SigningKeyMetadata;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.domain.key.SigningKeyView;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.repository.SigningKeyRepository;
import ru.zeker.keymaster.service.jwk.JwksBuilder;
import ru.zeker.keymaster.service.jwt.AccessTokenFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class SigningKeyRotationServiceIntegrationTest extends SigningKeyIntegrationTestBase {

    @Inject
    SigningKeyRepository repository;

    @Inject
    ActiveKeyResolver activeKeyResolver;

    @Inject
    AccessTokenFactory tokenFactory;

    @Inject
    JwksBuilder jwksBuilder;

    @Test
    void scheduleSuccessorCreatesSinglePlannedKeyAndSchedulesCurrentRetirement() throws Throwable {
        Instant now = Instant.now();
        String activeKid = createActiveKey(now.minus(Duration.ofDays(3)));

        SigningKeyView successor = run(() ->
                keys.scheduleSuccessor(Actor.SYSTEM, null, null));

        assertEquals(KeyState.PLANNED, successor.state());
        assertEquals(Algorithm.RS256, successor.algorithm());
        assertEquals(2L, count("SELECT count(*) AS c FROM keymaster.signing_key"));

        StoredKey active = loadStoredKey(activeKid);
        StoredKey planned = loadStoredKey(successor.kid());
        Instant expectedActivate = active.activateAt().toInstant().plus(Duration.ofDays(30));

        assertEquals(expectedActivate, planned.activateAt().toInstant());
        assertEquals(successor.publishAt().truncatedTo(java.time.temporal.ChronoUnit.MICROS),
                planned.publishAt().toInstant());
        assertEquals(planned.activateAt().toInstant(), active.retireAt().toInstant());
        assertEquals(planned.activateAt().toInstant().plus(lifecycle.removeDelay()),
                active.removeAt().toInstant());

        assertEquals(1L, auditCount("key.created", successor.kid()));
        String details = auditDetails("key.created", successor.kid());
        assertTrue(details.contains(successor.kid()));
        assertTrue(details.contains("publish_at"));
        assertTrue(details.contains("activate_at"));
        assertFalse(details.toLowerCase().contains("private"));
        assertFalse(details.toLowerCase().contains("nonce"));

        assertEquals(1L, auditCount("key.rescheduled", activeKid));
        String rescheduled = auditDetails("key.rescheduled", activeKid);
        assertNotNull(rescheduled);
        assertTrue(rescheduled.contains("\"old_retire_at\""));
        assertTrue(rescheduled.contains("\"new_retire_at\""));
        assertTrue(rescheduled.contains("\"old_remove_at\""));
        assertTrue(rescheduled.contains("\"new_remove_at\""));
    }

    @Test
    void scheduleSuccessorRejectsDuplicateAndInvalidScheduleWithoutSideEffects() throws Throwable {
        Instant now = Instant.now();
        createActiveKey(now.minus(Duration.ofDays(3)));
        SigningKeyView successor = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));
        StoredKey activeBefore = loadStoredKey(onlyActiveKid());
        long keysBefore = count("SELECT count(*) AS c FROM keymaster.signing_key");

        KeyMasterException duplicate = findCause(
                runFailure(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null)),
                KeyMasterException.class);
        assertNotNull(duplicate);
        assertEquals(ErrorCode.KEY_SUCCESSOR_EXISTS, duplicate.getCode());
        assertEquals(1L, auditCount("key.created", successor.kid()));

        Instant tooSoon = clock().instant().plusSeconds(1);
        KeyMasterException invalid = findCause(
                runFailure(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, tooSoon)),
                KeyMasterException.class);

        assertEquals(ErrorCode.KEY_SUCCESSOR_EXISTS, invalid.getCode());

        revokePlanned(successor.kid());
        StoredKey activeAfterCancel = loadStoredKey(onlyActiveKid());
        assertNull(activeAfterCancel.retireAt());
        assertNull(activeAfterCancel.removeAt());
        assertNotNull(activeBefore.activateAt());

        Instant requestedTooSoon = clock().instant().plusSeconds(1);
        KeyMasterException scheduleError = findCause(
                runFailure(() -> keys.scheduleSuccessor(TestActor.ADMIN, null, requestedTooSoon)),
                KeyMasterException.class);
        assertEquals(ErrorCode.KEY_INVALID_SCHEDULE, scheduleError.getCode());
        assertEquals(keysBefore, count("SELECT count(*) AS c FROM keymaster.signing_key"),
                "invalid schedule must not create a key");
    }

    @Test
    void scheduleSuccessorWithoutActiveKeyFailsWithSigningUnavailable() {
        KeyMasterException failure = findCause(
                runFailure(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null)),
                KeyMasterException.class);
        assertNotNull(failure);
        assertEquals(ErrorCode.SIGNING_UNAVAILABLE, failure.getCode());
    }

    @Test
    void revokeActiveWithReadySuccessorPromotesAndRemovesRevokedKeyFromJwks() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));
        backdatePublish(planned.kid(), now.minus(Duration.ofHours(1)));

        runVoid(() -> keys.revoke(TestActor.ADMIN, oldKid, false));

        Instant after = clock().instant();
        StoredKey oldKey = loadStoredKey(oldKid);
        StoredKey promoted = loadStoredKey(planned.kid());
        assertNotNull(oldKey.revokedAt());
        assertNotNull(oldKey.retireAt());
        assertFalse(oldKey.revokedAt().toInstant().isAfter(after));
        assertNull(promoted.revokedAt());
        assertFalse(promoted.activateAt().toInstant().isAfter(after));

        assertEquals(planned.kid(), run(() -> keys.findActive(after)).kid());
        List<KeyHeader> published = run(() -> keys.listPublished(after));
        assertEquals(List.of(planned.kid()), published.stream().map(KeyHeader::kid).toList());

        var activeData = run(() -> activeKeyResolver.activeKey(after));
        assertEquals(planned.kid(), activeData.kid());
        Subject subject = new Subject(UUID.randomUUID(), null, List.of("account"));
        SignedJWT token = (SignedJWT) tokenFactory.issue(activeData, subject, after);
        assertEquals(planned.kid(), token.getHeader().getKeyID());
        JWKSet jwks = run(() -> jwksBuilder.getJwks());
        assertNull(jwks.getKeyByKeyId(oldKid));
        JWK promotedJwk = jwks.getKeyByKeyId(planned.kid());
        assertNotNull(promotedJwk);
        assertTrue(token.verify(new RSASSAVerifier(promotedJwk.toRSAKey())));

        assertEquals(1L, auditCount("key.revoked", oldKid));
        assertEquals(1L, auditCount("key.promoted", planned.kid()));
        assertAuditContainsNoPrivateData("key.revoked", oldKid);
        assertAuditContainsNoPrivateData("key.promoted", planned.kid());
        assertTrue(auditDetails("key.revoked", oldKid).contains(oldKid));
        assertTrue(auditDetails("key.revoked", oldKid).contains("\"kid\""));
        assertTrue(auditDetails("key.promoted", planned.kid()).contains("activate_at"));

        runVoid(() -> keys.revoke(TestActor.ADMIN, oldKid, false));
        assertEquals(1L, auditCount("key.revoked", oldKid));
    }

    @Test
    void revokeActiveWithoutReadySuccessorReturnsConflictAndRollsBack() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));

        StoredKey oldBefore = loadStoredKey(oldKid);
        StoredKey plannedBefore = loadStoredKey(planned.kid());

        KeyMasterException failure = findCause(
                runFailure(() -> keys.revoke(TestActor.ADMIN, oldKid, false)),
                KeyMasterException.class);
        assertNotNull(failure);
        assertEquals(ErrorCode.KEY_NO_READY_SUCCESSOR, failure.getCode());

        StoredKey oldAfter = loadStoredKey(oldKid);
        StoredKey plannedAfter = loadStoredKey(planned.kid());
        assertEquals(oldBefore.revokedAt(), oldAfter.revokedAt());
        assertEquals(oldBefore.retireAt(), oldAfter.retireAt());
        assertEquals(oldBefore.removeAt(), oldAfter.removeAt());
        assertEquals(plannedBefore.activateAt(), plannedAfter.activateAt());
        assertEquals(plannedBefore.revokedAt(), plannedAfter.revokedAt());
        assertEquals(0L, auditCount("key.revoked", oldKid));
        assertEquals(0L, auditCount("key.promoted", planned.kid()));
    }

    @Test
    void forceRevokeRevokesActiveAndPlannedAndCreatesImmediatelyActiveKey() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));

        runVoid(() -> keys.revoke(TestActor.ADMIN, oldKid, true));

        Instant after = clock().instant();
        StoredKey oldKey = loadStoredKey(oldKid);
        StoredKey cancelled = loadStoredKey(planned.kid());
        assertNotNull(oldKey.revokedAt());
        assertNotNull(cancelled.revokedAt());
        assertNull(cancelled.removeAt());

        String newKid = run(() -> keys.findActive(after)).kid();
        assertFalse(newKid.equals(oldKid));
        assertFalse(newKid.equals(planned.kid()));
        StoredKey emergency = loadStoredKey(newKid);
        assertEquals(emergency.publishAt().toInstant(), emergency.activateAt().toInstant());
        assertFalse(emergency.activateAt().toInstant().isAfter(after));
        assertNull(emergency.revokedAt());

        List<KeyHeader> published = run(() -> keys.listPublished(after));
        assertEquals(List.of(newKid), published.stream().map(KeyHeader::kid).toList());

        assertEquals(1L, auditCount("key.revoked", oldKid));
        assertEquals(1L, auditCount("key.revoked", planned.kid()));
        assertEquals(1L, auditCount("key.created", newKid));
        assertAuditContainsNoPrivateData("key.revoked", oldKid);
        assertAuditContainsNoPrivateData("key.revoked", planned.kid());
        assertAuditContainsNoPrivateData("key.created", newKid);
    }

    @Test
    void revokePlannedCancelsRotationClearsCurrentScheduleAndAllowsNextSuccessor() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));

        runVoid(() -> keys.revoke(TestActor.ADMIN, planned.kid(), false));

        Instant after = clock().instant();
        StoredKey cancelled = loadStoredKey(planned.kid());
        StoredKey active = loadStoredKey(oldKid);

        assertNotNull(cancelled.revokedAt());
        assertEquals(cancelled.activateAt().toInstant(), cancelled.retireAt().toInstant());
        assertNull(cancelled.removeAt());
        assertNull(active.retireAt(), "cancelling planned key must clear current retire_at");
        assertNull(active.removeAt(), "cancelling planned key must clear current remove_at");

        assertEquals(oldKid, run(() -> keys.findActive(after)).kid());
        assertEquals(List.of(oldKid),
                run(() -> keys.listPublished(after)).stream().map(KeyHeader::kid).toList());
        assertEquals(1L, auditCount("key.revoked", planned.kid()));
        assertEquals(0L, auditCount("key.promoted", planned.kid()));
        assertEquals(2L, auditCount("key.rescheduled", oldKid));
        assertTrue(auditDetails("key.rescheduled", oldKid).contains("\"new_retire_at\""));

        SigningKeyView replacement = run(() -> keys.scheduleSuccessor(TestActor.ADMIN, null, null));
        assertEquals(KeyState.PLANNED, replacement.state());
        assertFalse(replacement.kid().equals(planned.kid()));
        StoredKey activeAfterReschedule = loadStoredKey(oldKid);
        assertNotNull(activeAfterReschedule.retireAt());
        assertNotNull(activeAfterReschedule.removeAt());
    }

    @Test
    void revokeActiveInvalidatesCachedKeyAfterCommitAndNextSignatureUsesSuccessor() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));
        backdatePublish(planned.kid(), now.minus(Duration.ofHours(1)));

        SigningKeyData cachedOld = run(() -> cache.get(
                new SigningKeyMetadata(oldKid, Algorithm.RS256)));
        assertEquals(oldKid, cachedOld.kid());

        runVoid(() -> keys.revoke(TestActor.ADMIN, oldKid, false));

        SigningKeyTestStore.delete(pool, oldKid);
        KeyMasterException lookupFailure = findCause(
                runFailure(() -> cache.get(new SigningKeyMetadata(oldKid, Algorithm.RS256))),
                KeyMasterException.class);
        assertNotNull(lookupFailure, "revoked key must be evicted from cache after commit");
        assertEquals(ErrorCode.SIGNING_UNAVAILABLE, lookupFailure.getCode());

        Instant after = clock().instant();
        SigningKeyData active = run(() -> activeKeyResolver.activeKey(after));
        assertEquals(planned.kid(), active.kid());
        Subject subject = new Subject(UUID.randomUUID(), null, List.of("account"));
        SignedJWT token = (SignedJWT) tokenFactory.issue(active, subject, after);
        assertEquals(planned.kid(), token.getHeader().getKeyID());
    }

    @Test
    void revokePlannedInvalidatesCachedCancelledKeyAfterCommit() throws Throwable {
        Instant now = Instant.now();
        createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));

        run(() -> cache.get(new SigningKeyMetadata(planned.kid(), Algorithm.RS256)));

        runVoid(() -> keys.revoke(TestActor.ADMIN, planned.kid(), false));

        SigningKeyTestStore.delete(pool, planned.kid());
        KeyMasterException lookupFailure = findCause(
                runFailure(() -> cache.get(new SigningKeyMetadata(planned.kid(), Algorithm.RS256))),
                KeyMasterException.class);
        assertNotNull(lookupFailure, "cancelled key must be evicted from cache after commit");
        assertEquals(ErrorCode.SIGNING_UNAVAILABLE, lookupFailure.getCode());
    }

    @Test
    void replacementOrderingReleasesOutgoingRangeBeforeOccupyingIncoming() throws Throwable {
        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofDays(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));

        Instant overlappingActivation = planned.activateAt().minusSeconds(60);
        Throwable reverseFailure = runFailure(() -> Panache.withTransaction(() ->
                repository.updateActivation(planned.kid(), overlappingActivation)));
        KeyMasterException conflict = findCause(reverseFailure, KeyMasterException.class);
        assertNotNull(conflict, () -> "expected domain conflict, got " + reverseFailure);
        assertEquals(ErrorCode.KEY_SCHEDULE_CONFLICT, conflict.getCode());
        assertEquals(planned.activateAt(),
                loadStoredKey(planned.kid()).activateAt().toInstant(),
                "failed transaction must roll back");

        Instant promotion = Instant.now().plusSeconds(1);
        run(() -> Panache.withTransaction(() -> repository.revokeActive(oldKid, promotion)
                .chain(() -> repository.updateActivation(planned.kid(), promotion))));
        assertEquals(planned.kid(), run(() -> keys.findActive(promotion.plusSeconds(1))).kid());
    }

    @Test
    void revokeUnknownKeyReturnsNotFound() {
        KeyMasterException failure = findCause(
                runFailure(() -> keys.revoke(TestActor.ADMIN, "a".repeat(43), false)),
                KeyMasterException.class);
        assertNotNull(failure);
        assertEquals(ErrorCode.KEY_NOT_FOUND, failure.getCode());
    }

    private void revokePlanned(String kid) {
        runVoid(() -> keys.revoke(TestActor.ADMIN, kid, false));
    }

    private void assertAuditContainsNoPrivateData(String action, String kid) {
        String details = auditDetails(action, kid);
        assertNotNull(details);
        StoredKey stored = loadStoredKey(kid);
        String lower = details.toLowerCase();
        assertFalse(lower.contains("private"));
        assertFalse(lower.contains("nonce"));
        assertFalse(details.contains(java.util.Base64.getEncoder().encodeToString(stored.privateKeyEnc())));
        assertFalse(details.contains(java.util.Base64.getEncoder().encodeToString(stored.nonce())));
    }

    private static Clock clock() {
        return Clock.systemUTC();
    }

    private static final class TestActor {
        static final ru.zeker.keymaster.domain.context.Actor ADMIN =
                new ru.zeker.keymaster.domain.context.Actor(UUID.randomUUID(), "test", null);
    }
}

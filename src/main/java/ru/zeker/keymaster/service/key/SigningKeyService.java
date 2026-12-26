package ru.zeker.keymaster.service.key;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.config.SigningConfig;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.SigningKey;
import ru.zeker.keymaster.domain.key.EncryptedKey;
import ru.zeker.keymaster.domain.key.GeneratedKey;
import ru.zeker.keymaster.domain.key.KeyHeader;
import ru.zeker.keymaster.domain.key.KeyLifecycle;
import ru.zeker.keymaster.domain.key.KeyState;
import ru.zeker.keymaster.domain.key.KeyTimeline;
import ru.zeker.keymaster.domain.key.MasterKeyReencryptionResult;
import ru.zeker.keymaster.domain.key.RotationPlanner;
import ru.zeker.keymaster.domain.key.SigningKeyInfo;
import ru.zeker.keymaster.domain.key.SigningKeyMetadata;
import ru.zeker.keymaster.domain.key.SigningKeyView;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyDecryptionException;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.mapper.SigningKeyMapper;
import ru.zeker.keymaster.repository.SigningKeyRepository;
import ru.zeker.keymaster.service.AuditService;
import ru.zeker.keymaster.util.AuditDetails;
import ru.zeker.keymaster.util.ExceptionTranslator;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class SigningKeyService {

    private static final int MAX_PLAN_ATTEMPTS = 3;
    private static final int PURGE_BATCH_SIZE = 100;
    private static final int MAX_PURGE_BATCHES = 10;
    private static final int REENCRYPT_BATCH_SIZE = 50;
    private static final int MAX_REENCRYPT_BATCHES = 20;

    private final SigningKeyRepository signingKeys;
    private final AuditService audits;
    private final KeyCipher cipher;
    private final SigningKeyGenerator generator;
    private final KeyLifecycle lifecycle;
    private final SigningKeyMapper mapper;
    private final SigningConfig signingConfig;
    private final KeysConfig keysConfig;
    private final Clock clock;
    private final SigningKeyCache cache;

    public Uni<Boolean> ensureInitialKey(Algorithm algorithm, Instant now) {
        return Panache.withSession(signingKeys::existsAny)
                .chain(exists -> exists
                        ? Uni.createFrom().item(false)
                        : createKey(Actor.SYSTEM, KeyTimeline.initial(now), algorithm, true)
                        .replaceWith(true))
                .onFailure(this::isScheduleConflict)
                .recoverWithUni(this::recheckAfterScheduleConflict);
    }

    public Uni<Void> createKey(Actor actor, KeyTimeline timeline, Algorithm algorithm) {
        return Uni.createFrom().deferred(() -> createKey(actor, timeline, algorithm, false));
    }

    public Uni<SigningKeyMetadata> findActive(Instant now) {
        return Panache.withSession(() -> signingKeys.findActiveKey(now)
                .onItem().ifNull().failWith(() ->
                        new KeyMasterException(ErrorCode.SIGNING_UNAVAILABLE))
                .invoke(key -> log.debug("Found active signing key: kid={}", key.kid()))
        );
    }

    public Uni<List<SigningKeyView>> list() {
        Instant now = clock.instant();
        return Panache.withSession(signingKeys::listInfos)
                .map(infos -> infos.stream()
                        .map(info -> SigningKeyView.of(info, lifecycle, now))
                        .toList());
    }

    public Uni<Long> purgeExpired() {
        Instant cutoff = clock.instant().minus(keysConfig.retention());
        return purgeExpired(cutoff, 0L, 0)
                .invoke(deleted -> {
                    if (deleted > 0) {
                        log.info("Purged {} terminal signing keys with terminal timestamp before {}",
                                deleted, cutoff);
                    }
                });
    }

    private Uni<Long> purgeExpired(Instant cutoff, long deleted, int batches) {
        if (batches >= MAX_PURGE_BATCHES) {
            return Uni.createFrom().item(deleted);
        }

        return Panache.withTransaction(() -> signingKeys.deleteTerminalBefore(cutoff, PURGE_BATCH_SIZE))
                .chain(purged -> {
                    long total = deleted + purged;
                    if (purged < PURGE_BATCH_SIZE) {
                        return Uni.createFrom().item(total);
                    }
                    return purgeExpired(cutoff, total, batches + 1);
                });
    }

    private Uni<ReencryptTotals> reencryptBatches(
            int activeVersion,
            Set<Integer> oldVersions,
            Instant now,
            ReencryptTotals totals,
            int batches
    ) {
        if (oldVersions.isEmpty() || batches >= MAX_REENCRYPT_BATCHES) {
            return Uni.createFrom().item(totals);
        }

        return Panache.withTransaction(() ->
                        signingKeys.lockStaleMasterKeyBatch(
                                        activeVersion, oldVersions, now, REENCRYPT_BATCH_SIZE)
                                .chain(rows -> reencryptRows(rows, activeVersion)))
                .chain(batch -> {
                    ReencryptTotals updated = totals.plus(batch);
                    if (batch.processed() < REENCRYPT_BATCH_SIZE) {
                        return Uni.createFrom().item(updated);
                    }
                    return reencryptBatches(activeVersion, oldVersions, now, updated, batches + 1);
                });
    }

    private Uni<Integer> shredBatches(Instant now, int total, int batches) {
        if (batches >= MAX_REENCRYPT_BATCHES) {
            return Uni.createFrom().item(total);
        }

        return Panache.withTransaction(
                        () -> signingKeys.shredTerminalPrivateKeys(now, REENCRYPT_BATCH_SIZE))
                .chain(shredded -> {
                    int count = total + shredded;
                    if (shredded < REENCRYPT_BATCH_SIZE) {
                        return Uni.createFrom().item(count);
                    }
                    return shredBatches(now, count, batches + 1);
                });
    }

    private Uni<ReencryptBatch> reencryptRows(List<SigningKey> rows, int activeVersion) {
        Uni<ReencryptBatch> result = Uni.createFrom()
                .item(new ReencryptBatch(rows.size(), 0, 0));

        for (SigningKey key : rows) {
            result = result.chain(acc -> reencryptRow(key, activeVersion)
                    .map(reencrypted -> new ReencryptBatch(
                            acc.processed(),
                            acc.reencrypted() + (reencrypted ? 1 : 0),
                            acc.failed() + (reencrypted ? 0 : 1))));
        }

        return result;
    }

    private Uni<Boolean> reencryptRow(SigningKey key, int activeVersion) {
        int oldVersion = key.getMasterKeyVersion();
        byte[] plaintext;
        try {
            plaintext = cipher.decrypt(key.encryptedKey(), key.getKid(), oldVersion);
        } catch (KeyDecryptionException e) {
            log.error("Failed to re-encrypt signing key {}: master key version {} is unavailable or invalid",
                    key.getKid(), oldVersion);
            return Uni.createFrom().item(false);
        }

        try {
            EncryptedKey encrypted = cipher.encrypt(plaintext, key.getKid());
            key.reencrypt(encrypted, activeVersion);
            return audits.recordKey(
                            Actor.SCHEDULER,
                            AuditAction.KEY_REENCRYPTED,
                            key.getKid(),
                            AuditDetails.keyReencrypted(key.getKid(), oldVersion, activeVersion))
                    .replaceWith(true);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    public Uni<Void> verifyMasterKeyCoverage() {
        Instant now = clock.instant();
        return Panache.withSession(
                        () -> signingKeys.findUnsupportedMasterKeyVersions(cipher.versions(), now))
                .map(unsupported -> {
                    if (!unsupported.isEmpty()) {
                        String missing = unsupported.stream()
                                .map(version -> "master_key_version " + version + " unavailable")
                                .collect(Collectors.joining(", "));
                        throw new IllegalStateException(
                                "Signing key rows require missing master key versions: " + missing);
                    }
                    return unsupported;
                })
                .replaceWithVoid();
    }

    public Uni<MasterKeyReencryptionResult> reencryptStaleKeys() {
        int activeVersion = cipher.activeVersion();
        Set<Integer> oldVersions = cipher.versions().stream()
                .filter(version -> version != activeVersion)
                .collect(Collectors.toUnmodifiableSet());
        Instant now = clock.instant();

        return shredBatches(now, 0, 0)
                .invoke(shredded -> {
                    if (shredded > 0) {
                        log.info("Crypto-shredded private key material of {} terminal signing keys",
                                shredded);
                    }
                })
                .chain(_ -> reencryptBatches(
                        activeVersion, oldVersions, now, new ReencryptTotals(0, 0), 0))
                .chain(totals -> Panache.withSession(
                                () -> signingKeys.countStaleMasterKeyRows(activeVersion, now))
                        .map(remaining -> new MasterKeyReencryptionResult(
                                totals.reencrypted(), totals.failed(), remaining)));
    }

    public Uni<List<KeyHeader>> listPublished(Instant now) {
        return Panache.withSession(() -> signingKeys.listPublishedKeys(now))
                .map(candidates -> {
                    List<KeyHeader> published = new ArrayList<>();

                    for (KeyHeader candidate : candidates) {
                        KeyState state = lifecycle.stateAt(candidate.timeline(), now);
                        if (!lifecycle.isPublished(state)) {
                            continue;
                        }
                        if (!signingConfig.isAllowed(candidate.alg())) {
                            log.error("Signing key {} has disallowed algorithm {} and is excluded from JWKS",
                                    candidate.kid(), candidate.alg());
                            continue;
                        }
                        published.add(candidate);
                    }

                    published.sort(Comparator.comparing(KeyHeader::publishAt)
                            .thenComparing(KeyHeader::kid));

                    log.debug(
                            "Found {} published signing keys out of {} candidates",
                            published.size(),
                            candidates.size()
                    );

                    return published;
                });
    }

    public Uni<SigningKeyView> scheduleSuccessor(Actor actor, Algorithm algorithm, Instant activateAt) {
        Algorithm resolved = algorithm == null ? signingConfig.algorithm() : algorithm;
        if (!signingConfig.isAllowed(resolved)) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED));
        }

        log.info("Scheduling signing key successor");

        return attemptScheduleSuccessor(actor, resolved, activateAt, 0)
                .onFailure().transform(ExceptionTranslator::translate)
                .map(key -> SigningKeyView.of(toInfo(key), lifecycle, clock.instant()));
    }

    public Uni<Void> revoke(Actor actor, String kid, boolean force) {
        log.info("Revoking signing key kid={}, force={}", kid, force);

        return attemptRevoke(actor, kid, force, 0)
                .onFailure().transform(ExceptionTranslator::translate);
    }

    public Uni<RotationPlanner.Plan> applyRotation(Actor actor, RotationPlanner planner) {
        return attemptApplyRotation(actor, planner, 0)
                .onFailure().transform(ExceptionTranslator::translate);
    }

    private Uni<SigningKey> attemptScheduleSuccessor(
            Actor actor,
            Algorithm algorithm,
            Instant requestedActivateAt,
            int attempt
    ) {
        Instant now = clock.instant();
        return Panache.withSession(signingKeys::listInfos)
                .chain(infos -> {
                    SuccessorPlan plan = planSuccessor(infos, now, requestedActivateAt);
                    return prepareKey(algorithm)
                            .chain(prepared -> applySuccessorLocked(
                                    actor, requestedActivateAt, now, plan, prepared));
                })
                .chain(outcome -> outcome.mustRetry()
                        ? retryScheduleSuccessor(actor, algorithm, requestedActivateAt, attempt)
                        : Uni.createFrom().item(outcome.key()));
    }

    private Uni<ScheduleOutcome> applySuccessorLocked(
            Actor actor,
            Instant requestedActivateAt,
            Instant now,
            SuccessorPlan expected,
            PreparedKey prepared
    ) {
        return Panache.withTransaction(() -> signingKeys.lockLifecycle()
                .chain(signingKeys::listInfos)
                .chain(infos -> {
                    SuccessorPlan current = planSuccessor(infos, now, requestedActivateAt);
                    if (!current.equals(expected)) {
                        return Uni.createFrom().item(ScheduleOutcome.retry());
                    }

                    SigningKeyInfo active = requireInfo(infos, current.activeKid());
                    return updateScheduleWithAudit(actor, active, current.activateAt(), current.removeAt())
                            .chain(() -> persistPrepared(actor, prepared, current.timeline()))
                            .map(ScheduleOutcome::created);
                }));
    }

    private Uni<SigningKey> retryScheduleSuccessor(
            Actor actor,
            Algorithm algorithm,
            Instant requestedActivateAt,
            int attempt
    ) {
        if (attempt + 1 >= MAX_PLAN_ATTEMPTS) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_SCHEDULE_CONFLICT));
        }
        return attemptScheduleSuccessor(actor, algorithm, requestedActivateAt, attempt + 1);
    }

    private SuccessorPlan planSuccessor(
            List<SigningKeyInfo> infos,
            Instant now,
            Instant requestedActivateAt
    ) {
        SigningKeyInfo active = findActive(infos, now);
        if (active == null) {
            throw new KeyMasterException(ErrorCode.SIGNING_UNAVAILABLE);
        }

        boolean successorExists = infos.stream()
                .filter(info -> !info.kid().equals(active.kid()))
                .map(info -> info.stateAt(lifecycle, now))
                .anyMatch(state -> state == KeyState.PLANNED || state == KeyState.PENDING);

        if (successorExists) {
            throw new KeyMasterException(ErrorCode.KEY_SUCCESSOR_EXISTS);
        }

        Instant activateAt = requestedActivateAt != null
                ? requestedActivateAt
                : defaultActivateAt(active, now);

        KeyTimeline timeline = KeyTimeline.scheduled(now, activateAt);
        try {
            lifecycle.validate(timeline, false);
        } catch (IllegalArgumentException e) {
            throw new KeyMasterException(ErrorCode.KEY_INVALID_SCHEDULE, e);
        }

        Instant removeAt = activateAt.plus(lifecycle.removeDelay());
        return new SuccessorPlan(active.kid(), now, activateAt, removeAt, timeline);
    }

    private Uni<RotationPlanner.Plan> attemptApplyRotation(
            Actor actor,
            RotationPlanner planner,
            int attempt
    ) {
        Instant now = clock.instant();
        return Panache.withSession(signingKeys::listInfos)
                .chain(infos -> {
                    RotationPlanner.Plan plan = rotationPlan(planner, infos, now);
                    if (!plan.hasAction()) {
                        return Uni.createFrom().item(RotationAttempt.plan(plan));
                    }

                    return prepareRotation(plan)
                            .chain(prepared -> applyRotationLocked(actor, planner, now, plan, prepared));
                })
                .chain(outcome -> outcome.mustRetry()
                        ? retryApplyRotation(actor, planner, attempt)
                        : invalidateAfterCommit(outcome.revokedKids()).replaceWith(outcome.plan()));
    }

    private Uni<RotationAttempt> applyRotationLocked(
            Actor actor,
            RotationPlanner planner,
            Instant now,
            RotationPlanner.Plan expected,
            PreparedRotation prepared
    ) {
        return Panache.withTransaction(() -> signingKeys.lockLifecycle()
                .chain(signingKeys::listInfos)
                .chain(infos -> {
                    RotationPlanner.Plan current = rotationPlan(planner, infos, now);
                    if (!current.action().equals(expected.action())) {
                        return Uni.createFrom().item(RotationAttempt.retry());
                    }

                    return executePreparedRotation(actor, current, infos, now, prepared)
                            .map(revokedKids -> RotationAttempt.applied(current, revokedKids));
                }));
    }

    private Uni<RotationPlanner.Plan> retryApplyRotation(
            Actor actor,
            RotationPlanner planner,
            int attempt
    ) {
        if (attempt + 1 >= MAX_PLAN_ATTEMPTS) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_SCHEDULE_CONFLICT));
        }
        return attemptApplyRotation(actor, planner, attempt + 1);
    }

    private RotationPlanner.Plan rotationPlan(
            RotationPlanner planner,
            List<SigningKeyInfo> infos,
            Instant now
    ) {
        if (infos.isEmpty()) {
            return emptyRotationPlan();
        }
        return planner.plan(infos, now);
    }

    private static RotationPlanner.Plan emptyRotationPlan() {
        return new RotationPlanner.Plan(new RotationPlanner.NoAction(), false, null, null);
    }

    private Uni<PreparedRotation> prepareRotation(RotationPlanner.Plan plan) {
        RotationPlanner.Action action = plan.action();

        if (action instanceof RotationPlanner.RepairCurrent
                || action instanceof RotationPlanner.PromoteSuccessor) {
            return Uni.createFrom().item(new PreparedRotation(null));
        }

        if (action instanceof RotationPlanner.CreateSuccessor create) {
            return prepareRotationKey(create.publishAt(), create.activateAt(), false);
        }

        if (action instanceof RotationPlanner.EmergencyKey(Instant publishAt, Instant activateAt)) {
            return prepareRotationKey(publishAt, activateAt, true);
        }

        return Uni.createFrom().failure(new IllegalStateException("Unsupported rotation action: " + action));
    }

    private Uni<PreparedRotation> prepareRotationKey(
            Instant publishAt,
            Instant activateAt,
            boolean initialKey
    ) {
        Algorithm algorithm = signingConfig.algorithm();
        if (!signingConfig.isAllowed(algorithm)) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED));
        }

        KeyTimeline timeline = KeyTimeline.scheduled(publishAt, activateAt);
        try {
            lifecycle.validate(timeline, initialKey);
        } catch (IllegalArgumentException e) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_INVALID_SCHEDULE, e));
        }
        return prepareKey(algorithm).map(PreparedRotation::new);
    }

    private Uni<List<String>> executePreparedRotation(
            Actor actor,
            RotationPlanner.Plan plan,
            List<SigningKeyInfo> infos,
            Instant now,
            PreparedRotation prepared
    ) {
        RotationPlanner.Action action = plan.action();

        if (action instanceof RotationPlanner.NoAction) {
            return Uni.createFrom().item(List.of());
        }

        if (action instanceof RotationPlanner.RepairCurrent(String kid, Instant retireAt, Instant removeAt)) {
            SigningKeyInfo active = requireInfo(infos, kid);
            return updateScheduleWithAudit(actor, active, retireAt, removeAt)
                    .replaceWith(List.of());
        }

        if (action instanceof RotationPlanner.PromoteSuccessor(String kid, Instant activateAt)) {
            SigningKeyInfo target = requireInfo(infos, kid);
            KeyTimeline promoted = new KeyTimeline(
                    target.publishAt(),
                    activateAt,
                    target.retireAt(),
                    target.removeAt(),
                    target.revokedAt()
            );
            return signingKeys.updateActivation(kid, activateAt)
                    .chain(updated -> updated == 0
                            ? Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_NOT_FOUND))
                            : audits.recordKey(actor, AuditAction.KEY_PROMOTED, kid,
                            AuditDetails.keyPromoted(kid, target.algorithm(), promoted)))
                    .replaceWith(List.of());
        }

        if (action instanceof RotationPlanner.CreateSuccessor(
                String currentKid, Instant publishAt, Instant activateAt, Instant retireAt, Instant removeAt
        )) {
            PreparedKey key = requirePrepared(prepared);
            SigningKeyInfo active = requireInfo(infos, currentKid);
            return updateScheduleWithAudit(actor, active, retireAt, removeAt)
                    .chain(() -> persistPrepared(actor, key, KeyTimeline.scheduled(publishAt, activateAt)))
                    .replaceWith(List.of());
        }

        if (action instanceof RotationPlanner.EmergencyKey(Instant publishAt, Instant activateAt)) {
            PreparedKey key = requirePrepared(prepared);
            List<SigningKeyInfo> scheduled = infos.stream()
                    .filter(info -> {
                        KeyState state = info.stateAt(lifecycle, now);
                        return state == KeyState.PLANNED || state == KeyState.PENDING;
                    })
                    .toList();
            List<String> cancelledKids = scheduled.stream().map(SigningKeyInfo::kid).toList();
            Uni<Void> cancelScheduled = sequential(scheduled,
                    info -> cancelPlannedKey(actor, info, now));

            return cancelScheduled
                    .chain(() -> persistPrepared(actor, key, KeyTimeline.scheduled(publishAt, activateAt)))
                    .replaceWith(cancelledKids);
        }

        return Uni.createFrom().failure(
                new IllegalStateException("Unsupported rotation action: " + action));
    }

    private Uni<Void> attemptRevoke(Actor actor, String kid, boolean force, int attempt) {
        Instant now = clock.instant();
        return Panache.withSession(signingKeys::listInfos)
                .chain(infos -> {
                    RevokePlan plan = planRevoke(infos, kid, force, now);
                    if (plan instanceof RevokeNoop) {
                        return Uni.createFrom().item(RevokeOutcome.none());
                    }
                    if (plan instanceof RevokeForcePlan forcePlan) {
                        return prepareKey(forcePlan.algorithm())
                                .chain(prepared -> applyRevokeLocked(
                                        actor, kid, force, now, plan, prepared));
                    }
                    return applyRevokeLocked(actor, kid, force, now, plan, null);
                })
                .chain(outcome -> outcome.mustRetry()
                        ? retryRevoke(actor, kid, force, attempt)
                        : invalidateAfterCommit(outcome.revokedKids()));
    }

    private Uni<RevokeOutcome> applyRevokeLocked(
            Actor actor,
            String kid,
            boolean force,
            Instant now,
            RevokePlan expected,
            PreparedKey prepared
    ) {
        return Panache.withTransaction(() -> signingKeys.lockLifecycle()
                .chain(signingKeys::listInfos)
                .chain(infos -> {
                    RevokePlan current = planRevoke(infos, kid, force, now);
                    if (!current.equals(expected)) {
                        return Uni.createFrom().item(RevokeOutcome.retry());
                    }

                    return executeRevoke(actor, current, infos, now, prepared)
                            .map(RevokeOutcome::applied);
                }));
    }

    private Uni<Void> retryRevoke(Actor actor, String kid, boolean force, int attempt) {
        if (attempt + 1 >= MAX_PLAN_ATTEMPTS) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_SCHEDULE_CONFLICT));
        }
        return attemptRevoke(actor, kid, force, attempt + 1);
    }

    private RevokePlan planRevoke(List<SigningKeyInfo> infos, String kid, boolean force, Instant now) {
        SigningKeyInfo target = infos.stream()
                .filter(info -> info.kid().equals(kid))
                .findFirst()
                .orElseThrow(() -> new KeyMasterException(ErrorCode.KEY_NOT_FOUND));

        return switch (target.stateAt(lifecycle, now)) {
            case ACTIVE -> force
                    ? planForceRevoke(infos, target, now)
                    : planActiveRevoke(infos, target, now);
            case PLANNED, PENDING -> new RevokePlannedPlan(
                    target.kid(),
                    infos.stream()
                            .filter(info -> !info.kid().equals(target.kid()))
                            .filter(info -> info.stateAt(lifecycle, now) == KeyState.ACTIVE)
                            .map(SigningKeyInfo::kid)
                            .toList(),
                    now
            );
            case RETIRED, REMOVED -> new RevokeRetiredPlan(target.kid(), now);
            case REVOKED -> new RevokeNoop(target.kid());
        };
    }

    private RevokePlan planActiveRevoke(
            List<SigningKeyInfo> infos,
            SigningKeyInfo target,
            Instant now
    ) {
        SigningKeyInfo successor = infos.stream()
                .filter(info -> !info.kid().equals(target.kid()))
                .filter(info -> info.stateAt(lifecycle, now) == KeyState.PLANNED)
                .filter(info -> !now.isBefore(info.publishAt().plus(lifecycle.publishLead())))
                .min(Comparator.comparing(SigningKeyInfo::activateAt)
                        .thenComparing(SigningKeyInfo::kid))
                .orElse(null);

        if (successor == null) {
            throw new KeyMasterException(ErrorCode.KEY_NO_READY_SUCCESSOR);
        }

        return new RevokeActivePlan(target.kid(), successor.kid(), now);
    }

    private RevokePlan planForceRevoke(
            List<SigningKeyInfo> infos,
            SigningKeyInfo target,
            Instant now
    ) {
        Algorithm algorithm = signingConfig.algorithm();
        if (!signingConfig.isAllowed(algorithm)) {
            throw new KeyMasterException(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED);
        }

        List<String> scheduledKids = infos.stream()
                .filter(info -> !info.kid().equals(target.kid()))
                .filter(info -> {
                    KeyState state = info.stateAt(lifecycle, now);
                    return state == KeyState.PLANNED || state == KeyState.PENDING;
                })
                .map(SigningKeyInfo::kid)
                .toList();

        return new RevokeForcePlan(target.kid(), algorithm, scheduledKids, now);
    }

    private Uni<List<String>> executeRevoke(
            Actor actor,
            RevokePlan plan,
            List<SigningKeyInfo> infos,
            Instant now,
            PreparedKey prepared
    ) {
        if (plan instanceof RevokeNoop) {
            return Uni.createFrom().item(List.of());
        }

        if (plan instanceof RevokeActivePlan activePlan) {
            SigningKeyInfo target = requireInfo(infos, activePlan.targetKid());
            SigningKeyInfo successor = requireInfo(infos, activePlan.successorKid());

            return signingKeys.revokeActive(target.kid(), now)
                    .chain(() -> signingKeys.updateActivation(successor.kid(), now))
                    .call(() -> {
                        KeyTimeline targetTimeline = new KeyTimeline(
                                target.publishAt(),
                                target.activateAt(),
                                now,
                                target.removeAt(),
                                now
                        );
                        return audits.recordKey(actor, AuditAction.KEY_REVOKED, target.kid(),
                                AuditDetails.keyRevoked(target.kid(), target.algorithm(), targetTimeline));
                    })
                    .call(() -> {
                        KeyTimeline successorTimeline = new KeyTimeline(
                                successor.publishAt(),
                                now,
                                successor.retireAt(),
                                successor.removeAt(),
                                successor.revokedAt()
                        );
                        return audits.recordKey(actor, AuditAction.KEY_PROMOTED, successor.kid(),
                                AuditDetails.keyPromoted(successor.kid(), successor.algorithm(), successorTimeline));
                    })
                    .replaceWith(List.of(target.kid()));
        }

        if (plan instanceof RevokeRetiredPlan retiredPlan) {
            SigningKeyInfo target = requireInfo(infos, retiredPlan.targetKid());

            return signingKeys.revokeOnly(target.kid(), now)
                    .call(() -> {
                        KeyTimeline targetTimeline = new KeyTimeline(
                                target.publishAt(),
                                target.activateAt(),
                                target.retireAt(),
                                target.removeAt(),
                                now
                        );
                        return audits.recordKey(actor, AuditAction.KEY_REVOKED, target.kid(),
                                AuditDetails.keyRevoked(target.kid(), target.algorithm(), targetTimeline));
                    })
                    .replaceWith(List.of(target.kid()));
        }

        if (plan instanceof RevokePlannedPlan plannedPlan) {
            SigningKeyInfo target = requireInfo(infos, plannedPlan.targetKid());
            List<SigningKeyInfo> active = plannedPlan.activeKids().stream()
                    .map(activeKid -> requireInfo(infos, activeKid))
                    .toList();

            Uni<Void> resetActive = sequential(active,
                    activeKey -> resetScheduleWithAudit(actor, activeKey));

            return cancelPlannedKey(actor, target, now)
                    .chain(() -> resetActive)
                    .replaceWith(List.of(target.kid()));
        }

        if (plan instanceof RevokeForcePlan forcePlan) {
            SigningKeyInfo target = requireInfo(infos, forcePlan.targetKid());
            PreparedKey key = requirePrepared(prepared);
            List<SigningKeyInfo> scheduled = forcePlan.scheduledKids().stream()
                    .map(scheduledKid -> requireInfo(infos, scheduledKid))
                    .toList();
            List<String> revokedKids = new ArrayList<>();
            revokedKids.add(target.kid());
            revokedKids.addAll(forcePlan.scheduledKids());

            Uni<Void> cancelScheduled = sequential(scheduled,
                    scheduledKey -> cancelPlannedKey(actor, scheduledKey, now));

            return signingKeys.revokeActive(target.kid(), now)
                    .chain(() -> cancelScheduled)
                    .chain(() -> persistPrepared(actor, key, KeyTimeline.initial(forcePlan.now())))
                    .call(() -> {
                        KeyTimeline targetTimeline = new KeyTimeline(
                                target.publishAt(),
                                target.activateAt(),
                                now,
                                target.removeAt(),
                                now
                        );
                        return audits.recordKey(actor, AuditAction.KEY_REVOKED, target.kid(),
                                AuditDetails.keyRevoked(target.kid(), target.algorithm(), targetTimeline));
                    })
                    .replaceWith(revokedKids);
        }

        return Uni.createFrom().failure(
                new IllegalStateException("Unsupported revoke plan: " + plan));
    }

    private Uni<Void> cancelPlannedKey(Actor actor, SigningKeyInfo target, Instant now) {
        return signingKeys.cancelPlanned(target.kid(), now)
                .call(() -> {
                    KeyTimeline targetTimeline = new KeyTimeline(
                            target.publishAt(),
                            target.activateAt(),
                            target.activateAt(),
                            null,
                            now
                    );
                    return audits.recordKey(actor, AuditAction.KEY_REVOKED, target.kid(),
                            AuditDetails.keyRevoked(target.kid(), target.algorithm(), targetTimeline));
                })
                .replaceWithVoid();
    }

    private Uni<Void> updateScheduleWithAudit(
            Actor actor,
            SigningKeyInfo key,
            Instant retireAt,
            Instant removeAt
    ) {
        return signingKeys.updateSchedule(key.kid(), retireAt, removeAt)
                .chain(updated -> updated == 0
                        ? Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_NOT_FOUND))
                        : recordRescheduled(actor, key, retireAt, removeAt));
    }

    private Uni<Void> resetScheduleWithAudit(Actor actor, SigningKeyInfo key) {
        return signingKeys.resetSchedule(key.kid())
                .chain(updated -> updated == 0
                        ? Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_NOT_FOUND))
                        : recordRescheduled(actor, key, null, null));
    }

    private Uni<Void> recordRescheduled(
            Actor actor,
            SigningKeyInfo key,
            Instant retireAt,
            Instant removeAt
    ) {
        KeyTimeline before = key.timeline();
        KeyTimeline after = new KeyTimeline(
                key.publishAt(),
                key.activateAt(),
                retireAt,
                removeAt,
                key.revokedAt()
        );
        if (before.equals(after)) {
            return Uni.createFrom().voidItem();
        }
        return audits.recordKey(actor, AuditAction.KEY_RESCHEDULED, key.kid(),
                AuditDetails.keyRescheduled(key.kid(), key.algorithm(), before, after));
    }

    private Uni<Void> invalidateAfterCommit(List<String> kids) {
        if (kids.isEmpty()) {
            return Uni.createFrom().voidItem();
        }

        Uni<Void> result = Uni.createFrom().voidItem();
        for (String kid : kids) {
            result = result.chain(() -> cache.invalidate(kid));
        }
        return result;
    }

    private Uni<PreparedKey> prepareKey(Algorithm algorithm) {
        if (!signingConfig.isAllowed(algorithm)) {
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED));
        }

        return generator.generate(algorithm)
                .invoke(key -> log.debug("Signing key pair generated, kid={}", key.kid()))
                .map(this::encryptKeyPair)
                .map(pair -> new PreparedKey(algorithm, pair));
    }

    private Uni<SigningKey> persistPrepared(Actor actor, PreparedKey prepared, KeyTimeline timeline) {
        SigningKey key = mapper.toEntity(
                prepared.pair(), timeline, prepared.algorithm(), cipher.activeVersion());
        return persistKey(actor, key);
    }

    private static <T> Uni<Void> sequential(List<T> items, Function<T, Uni<Void>> action) {
        Uni<Void> result = Uni.createFrom().voidItem();
        for (T item : items) {
            result = result.chain(() -> action.apply(item));
        }
        return result;
    }

    private SigningKeyInfo findActive(List<SigningKeyInfo> infos, Instant now) {
        return infos.stream()
                .filter(info -> info.stateAt(lifecycle, now) == KeyState.ACTIVE)
                .max(Comparator.comparing(SigningKeyInfo::activateAt)
                        .thenComparing(SigningKeyInfo::kid))
                .orElse(null);
    }

    private static SigningKeyInfo requireInfo(List<SigningKeyInfo> infos, String kid) {
        return infos.stream()
                .filter(info -> info.kid().equals(kid))
                .findFirst()
                .orElseThrow(() -> new KeyMasterException(ErrorCode.KEY_NOT_FOUND));
    }

    private static PreparedKey requirePrepared(PreparedRotation prepared) {
        if (prepared == null || prepared.key() == null) {
            throw new IllegalStateException("Prepared key is required for this rotation action");
        }
        return prepared.key();
    }

    private static PreparedKey requirePrepared(PreparedKey prepared) {
        if (prepared == null) {
            throw new IllegalStateException("Prepared key is required for this revoke plan");
        }
        return prepared;
    }

    private Instant defaultActivateAt(SigningKeyInfo active, Instant now) {
        Instant target = active.activateAt().plus(keysConfig.rotationPeriod());
        Instant earliest = now.plus(lifecycle.publishLead());
        return target.isAfter(earliest) ? target : earliest;
    }

    private Uni<Void> createKey(Actor actor, KeyTimeline timeline, Algorithm algorithm, boolean initialKey) {
        requireAllowedAlgorithm(algorithm);
        lifecycle.validate(timeline, initialKey);
        log.info("Starting signing key creation");

        return generator.generate(algorithm)
                .invoke(key -> log.debug("Signing key pair generated, kid={}", key.kid()))
                .map(this::encryptKeyPair)
                .map(pair -> mapper.toEntity(pair, timeline, algorithm, cipher.activeVersion()))
                .chain(key -> Panache.withTransaction(() -> persistKey(actor, key)))
                .replaceWithVoid()
                .onFailure().transform(ExceptionTranslator::translate)
                .invoke(() -> log.info("Signing key creation completed successfully"))
                .onFailure(e -> !(initialKey && isScheduleConflict(e)))
                .invoke(e -> log.error("Signing key creation failed: {}", e.getMessage()));
    }

    private void requireAllowedAlgorithm(Algorithm algorithm) {
        if (!signingConfig.isAllowed(algorithm)) {
            throw new KeyMasterException(ErrorCode.KEY_ALGORITHM_NOT_ALLOWED);
        }
    }

    private Uni<Boolean> recheckAfterScheduleConflict(Throwable failure) {
        log.debug("Initial signing key creation conflicted with another instance; re-checking key presence");

        return Panache.withSession(signingKeys::existsAny)
                .chain(exists -> exists
                        ? Uni.createFrom().item(false)
                        : Uni.createFrom().failure(new IllegalStateException(
                        "Initial signing key creation failed: another instance won the race, "
                                + "but no signing key exists. Check the database and master key configuration.",
                        failure)));
    }

    private boolean isScheduleConflict(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof KeyMasterException exception
                    && exception.hasCode(ErrorCode.KEY_SCHEDULE_CONFLICT)) {
                return true;
            }
        }

        return false;
    }

    private Uni<SigningKey> persistKey(Actor actor, SigningKey key) {
        return signingKeys.create(key)
                .invoke(sk -> log.info("Signing key {} successfully saved", sk.getKid()))
                .call(sk -> audits.recordKey(actor, AuditAction.KEY_CREATED, sk, AuditDetails.keyCreated(sk)))
                .replaceWith(key);
    }

    private Map.Entry<EncryptedKey, GeneratedKey> encryptKeyPair(GeneratedKey generatedKey) {
        try {
            EncryptedKey encryptedKey = cipher.encrypt(generatedKey.privatePkcs8(), generatedKey.kid());
            log.debug("Private key encrypted successfully, kid={}", generatedKey.kid());
            return Map.entry(encryptedKey, generatedKey);
        } catch (Exception e) {
            log.error("Failed to encrypt private key, kid={}", generatedKey.kid());
            throw e;
        } finally {
            Secrets.wipe(generatedKey.privatePkcs8());
        }
    }

    private static SigningKeyInfo toInfo(SigningKey key) {
        KeyTimeline timeline = key.getTimeline();
        return new SigningKeyInfo(
                key.getKid(),
                key.getAlg(),
                timeline.publishAt(),
                timeline.activateAt(),
                timeline.retireAt(),
                timeline.removeAt(),
                timeline.revokedAt(),
                key.getCreatedAt()
        );
    }

    private record PreparedKey(Algorithm algorithm, Map.Entry<EncryptedKey, GeneratedKey> pair) {
    }

    private record ReencryptBatch(int processed, int reencrypted, int failed) {
    }

    private record ReencryptTotals(int reencrypted, int failed) {

        ReencryptTotals plus(ReencryptBatch batch) {
            return new ReencryptTotals(
                    reencrypted + batch.reencrypted(),
                    failed + batch.failed());
        }
    }

    private record PreparedRotation(PreparedKey key) {
    }

    private record SuccessorPlan(
            String activeKid,
            Instant publishAt,
            Instant activateAt,
            Instant removeAt,
            KeyTimeline timeline
    ) {
    }

    private record ScheduleOutcome(SigningKey key, boolean mustRetry) {

        static ScheduleOutcome created(SigningKey key) {
            return new ScheduleOutcome(key, false);
        }

        static ScheduleOutcome retry() {
            return new ScheduleOutcome(null, true);
        }
    }

    private record RotationAttempt(
            RotationPlanner.Plan plan,
            List<String> revokedKids,
            boolean mustRetry
    ) {

        static RotationAttempt plan(RotationPlanner.Plan plan) {
            return new RotationAttempt(plan, List.of(), false);
        }

        static RotationAttempt applied(RotationPlanner.Plan plan, List<String> revokedKids) {
            return new RotationAttempt(plan, revokedKids, false);
        }

        static RotationAttempt retry() {
            return new RotationAttempt(null, List.of(), true);
        }
    }

    private sealed interface RevokePlan permits RevokeNoop, RevokeActivePlan, RevokeForcePlan,
            RevokePlannedPlan, RevokeRetiredPlan {
    }

    private record RevokeNoop(String kid) implements RevokePlan {
    }

    private record RevokeActivePlan(String targetKid, String successorKid, Instant now) implements RevokePlan {
    }

    private record RevokeForcePlan(
            String targetKid,
            Algorithm algorithm,
            List<String> scheduledKids,
            Instant now
    ) implements RevokePlan {
    }

    private record RevokePlannedPlan(String targetKid, List<String> activeKids, Instant now)
            implements RevokePlan {
    }

    private record RevokeRetiredPlan(String targetKid, Instant now) implements RevokePlan {
    }

    private record RevokeOutcome(List<String> revokedKids, boolean mustRetry) {

        static RevokeOutcome none() {
            return new RevokeOutcome(List.of(), false);
        }

        static RevokeOutcome applied(List<String> revokedKids) {
            return new RevokeOutcome(revokedKids, false);
        }

        static RevokeOutcome retry() {
            return new RevokeOutcome(List.of(), true);
        }
    }
}

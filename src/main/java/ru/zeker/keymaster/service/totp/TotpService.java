package ru.zeker.keymaster.service.totp;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.quarkus.scheduler.Scheduled;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.config.TotpConfig;
import ru.zeker.keymaster.domain.AuditAction;
import ru.zeker.keymaster.domain.PrincipalKind;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.LoginChallenge;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.TotpCredential;
import ru.zeker.keymaster.domain.entity.TotpRecoveryCode;
import ru.zeker.keymaster.domain.key.MasterKeyReencryptionResult;
import ru.zeker.keymaster.domain.oauth.ClientSecrets;
import ru.zeker.keymaster.dto.request.TotpConfirmRequest;
import ru.zeker.keymaster.dto.request.TotpDisableRequest;
import ru.zeker.keymaster.dto.request.TotpSetupRequest;
import ru.zeker.keymaster.dto.response.TotpConfirmResponse;
import ru.zeker.keymaster.dto.response.TotpSetupResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.repository.LoginChallengeRepository;
import ru.zeker.keymaster.repository.PrincipalRepository;
import ru.zeker.keymaster.repository.TotpCredentialRepository;
import ru.zeker.keymaster.repository.TotpRecoveryCodeRepository;
import ru.zeker.keymaster.service.AuditService;
import ru.zeker.keymaster.service.jwt.RefreshTokenService;
import ru.zeker.keymaster.service.password.PasswordHasher;
import ru.zeker.keymaster.service.throttle.ThrottleTicket;
import ru.zeker.keymaster.service.throttle.TotpThrottle;
import ru.zeker.keymaster.util.AuditDetails;
import ru.zeker.keymaster.util.Secrets;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class TotpService {

    private static final Pattern CHALLENGE_TOKEN = Pattern.compile("^[A-Za-z0-9_-]{43}$");
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final int REENCRYPT_BATCH_SIZE = 100;
    private static final int MAX_REENCRYPT_BATCHES = 20;
    private static final String AUDIT_TARGET_USER = "user";

    private final TotpCredentialRepository credentials;
    private final TotpRecoveryCodeRepository recoveryCodes;
    private final LoginChallengeRepository challenges;
    private final PrincipalRepository principals;
    private final TotpSecretCipher cipher;
    private final OtpService otp;
    private final TotpConfig config;
    private final TotpThrottle throttle;
    private final PasswordHasher hasher;
    private final RefreshTokenService refreshTokens;
    private final AuditService audits;
    private final SecureRandom random;
    private final Clock clock;

    public record Challenge(String challengeId, long expiresInSeconds) {
    }

    public record VerifiedChallenge(UUID principalId, String login) {
    }

    public Uni<TotpSetupResponse> setup(Actor actor, TotpSetupRequest request) {
        UUID principalId = requireActor(actor);
        char[] password = request == null ? null : request.password();

        return verifyPassword(principalId, password)
                .chain(principal -> Panache.withTransaction(() -> startSetup(principal)))
                .onTermination().invoke(() -> Secrets.wipe(password));
    }

    private Uni<TotpSetupResponse> startSetup(Principal principal) {
        UUID principalId = principal.getId();
        return credentials.findByPrincipalId(principalId)
                .chain(existing -> {
                    if (existing != null && existing.isConfirmed()) {
                        return Uni.createFrom().failure(new KeyMasterException(ErrorCode.TOTP_ALREADY_ENABLED));
                    }

                    String secret = otp.generateSecret();
                    TotpSecretCipher.EncryptedSecret encrypted = cipher.encrypt(principalId, secret);

                    TotpCredential target = existing;
                    boolean isNew = target == null;
                    if (isNew) {
                        target = new TotpCredential();
                        target.setPrincipalId(principalId);
                    }
                    target.setConfirmedAt(null);
                    target.setLastUsedStep(null);
                    target.setSecretCiphertext(encrypted.ciphertext());
                    target.setSecretNonce(encrypted.nonce());
                    target.setMasterKeyVersion(encrypted.masterKeyVersion());
                    TotpCredential toPersist = target;
                    Uni<Void> persist = isNew
                            ? credentials.persist(toPersist).replaceWithVoid()
                            : credentials.flush();

                    TotpSetupResponse response = new TotpSetupResponse(
                            secret,
                            otp.otpauthUri(secret, principal.getLogin())
                    );

                    return recoveryCodes.deleteByPrincipalId(principalId)
                            .chain(() -> persist)
                            .replaceWith(response);
                });
    }

    public Uni<TotpConfirmResponse> confirm(Actor actor, TotpConfirmRequest request) {
        UUID principalId = requireActor(actor);
        char[] code = request == null ? null : request.code();
        String codeValue = toString(code);
        Instant now = clock.instant();

        return Panache.withTransaction(() -> credentials.findByPrincipalId(principalId)
                        .chain(credential -> {
                            if (credential == null) {
                                return Uni.createFrom().failure(new KeyMasterException(ErrorCode.TOTP_NOT_PENDING));
                            }
                            if (credential.isConfirmed()) {
                                return Uni.createFrom().failure(new KeyMasterException(ErrorCode.TOTP_ALREADY_ENABLED));
                            }

                            String secret = decrypt(credential);
                            OptionalLong step = otp.matchStep(secret, codeValue, now);
                            if (step.isEmpty()) {
                                return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INVALID_TOTP_CODE));
                            }

                            credential.setConfirmedAt(now);
                            credential.setLastUsedStep(step.getAsLong());

                            List<String> plaintextCodes = RecoveryCodes.generate(config.recoveryCodes(), random);
                            return recoveryCodes.deleteByPrincipalId(principalId)
                                    .chain(() -> persistRecoveryCodes(principalId, plaintextCodes))
                                    .chain(credentials::flush)
                                    .chain(() -> challenges.deleteByPrincipalId(principalId))
                                    .chain(() -> refreshTokens.revokeAllForPrincipal(
                                            principalId, RevokedReason.TOTP_CHANGED, now))
                                    .chain(() -> audits.record(actor, AuditAction.TOTP_ENABLED,
                                            AUDIT_TARGET_USER, principalId.toString(), Map.of()))
                                    .replaceWith(new TotpConfirmResponse(plaintextCodes));
                        }))
                .onTermination().invoke(() -> Secrets.wipe(code))
                .invoke(_ -> log.info("TOTP enabled: userId={}", principalId));
    }

    public Uni<Void> disable(Actor actor, TotpDisableRequest request) {
        UUID principalId = requireActor(actor);
        char[] password = request == null ? null : request.password();
        String code = request == null ? null : request.code();
        Instant now = clock.instant();

        return verifyPassword(principalId, password)
                .chain(principal -> Panache.withTransaction(() -> credentials.findByPrincipalId(principalId)
                        .chain(credential -> {
                            if (credential == null || !credential.isConfirmed()) {
                                return Uni.createFrom().failure(new KeyMasterException(ErrorCode.TOTP_NOT_ENABLED));
                            }
                            return verifyCodeForRemoval(actor, principalId, credential, principal.getLogin(), code, now)
                                    .chain(() -> removeCredentials(principalId, now))
                                    .chain(() -> audits.record(actor, AuditAction.TOTP_DISABLED,
                                            AUDIT_TARGET_USER, principalId.toString(),
                                            AuditDetails.login(principal.getLogin())));
                        })))
                .onTermination().invoke(() -> Secrets.wipe(password))
                .invoke(_ -> log.info("TOTP disabled: userId={}", principalId));
    }

    public Uni<TotpConfirmResponse> regenerateRecoveryCodes(Actor actor, TotpDisableRequest request) {
        UUID principalId = requireActor(actor);
        char[] password = request == null ? null : request.password();
        String code = request == null ? null : request.code();
        Instant now = clock.instant();

        return verifyPassword(principalId, password)
                .chain(principal -> Panache.withTransaction(() -> credentials.findByPrincipalId(principalId)
                        .chain(credential -> {
                            if (credential == null || !credential.isConfirmed()) {
                                return Uni.createFrom().failure(new KeyMasterException(ErrorCode.TOTP_NOT_ENABLED));
                            }
                            return verifyCodeForRemoval(actor, principalId, credential, principal.getLogin(), code, now)
                                    .chain(() -> recoveryCodes.deleteByPrincipalId(principalId))
                                    .chain(() -> {
                                        List<String> plaintextCodes = RecoveryCodes.generate(config.recoveryCodes(), random);
                                        return persistRecoveryCodes(principalId, plaintextCodes)
                                                .replaceWith(new TotpConfirmResponse(plaintextCodes));
                                    })
                                    .chain(response -> audits.record(
                                            actor,
                                            AuditAction.TOTP_RECOVERY_REGENERATED,
                                            AUDIT_TARGET_USER,
                                            principalId.toString(),
                                            AuditDetails.login(principal.getLogin())
                                    ).replaceWith(response));
                        })))
                .onTermination().invoke(() -> Secrets.wipe(password))
                .invoke(_ -> log.info("TOTP recovery codes regenerated: userId={}", principalId));
    }

    public Uni<Void> adminReset(Actor actor, UUID userId) {
        Instant now = clock.instant();

        return Panache.withTransaction(() -> principals.findById(userId)
                        .onItem().ifNull().failWith(() -> new KeyMasterException(ErrorCode.USER_NOT_FOUND))
                        .chain(principal -> {
                            if (principal.getKind() != PrincipalKind.USER) {
                                return Uni.createFrom().failure(new KeyMasterException(ErrorCode.USER_NOT_FOUND));
                            }
                            return removeCredentials(userId, now)
                                    .chain(() -> audits.recordUser(
                                            actor, AuditAction.TOTP_RESET, principal,
                                            AuditDetails.login(principal.getLogin())));
                        }))
                .invoke(_ -> log.info("TOTP reset by admin: userId={}, actorId={}",
                        userId, actor == null ? null : actor.userId()));
    }

    public Uni<Boolean> isEnabled(UUID principalId) {
        return Panache.withSession(() -> credentials.findConfirmedByPrincipalId(principalId)
                .map(Objects::nonNull));
    }

    public Uni<Optional<TotpSetupResponse>> pendingSetup(Actor actor) {
        UUID principalId = requireActor(actor);
        return Panache.withSession(() -> credentials.findByPrincipalId(principalId)
                .flatMap(credential -> {
                    if (credential == null || credential.isConfirmed()) {
                        return Uni.createFrom().item(Optional.<TotpSetupResponse>empty());
                    }
                    return principals.findById(principalId).map(principal -> {
                        if (principal == null) {
                            return Optional.<TotpSetupResponse>empty();
                        }
                        String secret = decrypt(credential);
                        return Optional.of(new TotpSetupResponse(
                                secret,
                                otp.otpauthUri(secret, principal.getLogin())
                        ));
                    });
                }));
    }

    public Uni<Challenge> createChallenge(UUID principalId, String login, Instant now) {
        String rawToken = ClientSecrets.generate(random);
        String tokenHash = Secrets.sha256Hex(rawToken);

        LoginChallenge challenge = new LoginChallenge();
        challenge.setTokenHash(tokenHash);
        challenge.setPrincipalId(principalId);
        challenge.setLogin(login);
        challenge.setCreatedAt(now);
        challenge.setExpiresAt(now.plus(config.challengeTtl()));
        challenge.setFailedAttempts(0);

        return Panache.withTransaction(() -> challenges.persist(challenge))
                .replaceWith(new Challenge(rawToken, config.challengeTtl().toSeconds()));
    }

    public Uni<VerifiedChallenge> verifyChallenge(
            Actor actor,
            String rawChallengeId,
            char[] code,
            Instant now
    ) {
        if (rawChallengeId == null || !CHALLENGE_TOKEN.matcher(rawChallengeId).matches()) {
            Secrets.wipe(code);
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INVALID_LOGIN_CHALLENGE));
        }

        String codeValue = toString(code);
        String tokenHash = Secrets.sha256Hex(rawChallengeId);

        return Panache.withSession(() -> challenges.findById(tokenHash))
                .chain(challenge -> {
                    if (!isChallengeUsable(challenge, now)) {
                        return invalidChallenge();
                    }

                    ThrottleTicket ticket;
                    try {
                        ticket = throttle.acquire(actor.clientIp(), challenge.getLogin());
                    } catch (KeyMasterException e) {
                        return Uni.createFrom().failure(e);
                    }

                    return verifyCode(actor, challenge, tokenHash, codeValue, now)
                            .onItem().invoke(_ -> ticket.success())
                            .onFailure(failure -> !isInvalidTotpCode(failure)).invoke(ticket::refund);
                })
                .onTermination().invoke(() -> Secrets.wipe(code));
    }

    private boolean isChallengeUsable(LoginChallenge challenge, Instant now) {
        return challenge != null
                && challenge.getConsumedAt() == null
                && challenge.getExpiresAt().isAfter(now)
                && challenge.getFailedAttempts() < config.maxAttempts();
    }

    private Uni<VerifiedChallenge> verifyCode(
            Actor actor,
            LoginChallenge challenge,
            String tokenHash,
            String code,
            Instant now
    ) {
        if (OtpService.isTotpFormat(code)) {
            return verifyTotp(challenge, tokenHash, code, now);
        }

        String canonical = RecoveryCodes.canonicalize(code);
        if (canonical != null) {
            return verifyRecovery(actor, challenge, tokenHash, canonical, now);
        }

        return rejectCode(tokenHash, now);
    }

    private Uni<VerifiedChallenge> verifyTotp(
            LoginChallenge challenge,
            String tokenHash,
            String code,
            Instant now
    ) {
        return Panache.withSession(() -> credentials.findConfirmedByPrincipalId(challenge.getPrincipalId()))
                .chain(credential -> {
                    if (credential == null) {
                        return invalidChallenge();
                    }

                    String secret = decrypt(credential);
                    OptionalLong matched = otp.matchStep(secret, code, now);
                    if (matched.isEmpty()) {
                        return rejectCode(tokenHash, now);
                    }

                    long step = matched.getAsLong();
                    return Panache.withTransaction(() -> credentials
                                    .claimStep(credential.getPrincipalId(), step, now)
                                    .chain(claimed -> {
                                        if (claimed != 1) {
                                            return Uni.createFrom().failure(new CodeRejectedException());
                                        }
                                        return consumeChallenge(tokenHash, now, challenge);
                                    }))
                            .onFailure(failure -> failure instanceof CodeRejectedException)
                            .recoverWithUni(_ -> rejectCode(tokenHash, now))
                            .onFailure(failure -> failure instanceof ChallengeRejectedException)
                            .recoverWithUni(_ -> invalidChallenge());
                });
    }

    private Uni<VerifiedChallenge> verifyRecovery(
            Actor actor,
            LoginChallenge challenge,
            String tokenHash,
            String canonicalCode,
            Instant now
    ) {
        byte[] codeHash = RecoveryCodes.hash(canonicalCode);
        return Panache.withTransaction(() -> recoveryCodes
                        .consume(challenge.getPrincipalId(), codeHash, now)
                        .chain(consumed -> {
                            if (consumed != 1) {
                                return Uni.createFrom().failure(new CodeRejectedException());
                            }
                            return consumeChallenge(tokenHash, now, challenge)
                                    .chain(verified -> audits.record(
                                            actor,
                                            AuditAction.TOTP_RECOVERY_USED,
                                            AUDIT_TARGET_USER,
                                            challenge.getPrincipalId().toString(),
                                            Map.of("login", challenge.getLogin())
                                    ).replaceWith(verified));
                        }))
                .onFailure(failure -> failure instanceof CodeRejectedException)
                .recoverWithUni(_ -> rejectCode(tokenHash, now))
                .onFailure(failure -> failure instanceof ChallengeRejectedException)
                .recoverWithUni(_ -> invalidChallenge())
                .onTermination().invoke(() -> Secrets.wipe(codeHash));
    }

    private Uni<VerifiedChallenge> consumeChallenge(
            String tokenHash,
            Instant now,
            LoginChallenge challenge
    ) {
        return challenges.consume(tokenHash, now, config.maxAttempts())
                .map(consumed -> {
                    if (consumed != 1) {
                        throw new ChallengeRejectedException();
                    }
                    return new VerifiedChallenge(challenge.getPrincipalId(), challenge.getLogin());
                });
    }

    private Uni<VerifiedChallenge> rejectCode(String tokenHash, Instant now) {
        return Panache.withTransaction(() -> challenges.recordFailure(tokenHash, now, config.maxAttempts()))
                .chain(_ -> Uni.createFrom().failure(new KeyMasterException(ErrorCode.INVALID_TOTP_CODE)));
    }

    private static Uni<VerifiedChallenge> invalidChallenge() {
        return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INVALID_LOGIN_CHALLENGE));
    }

    private Uni<Void> verifyCodeForRemoval(
            Actor actor,
            UUID principalId,
            TotpCredential credential,
            String login,
            String code,
            Instant now
    ) {
        if (OtpService.isTotpFormat(code)) {
            String secret = decrypt(credential);
            if (otp.matchStep(secret, code, now).isEmpty()) {
                return invalidTotp();
            }
            return Uni.createFrom().voidItem();
        }

        String canonical = RecoveryCodes.canonicalize(code);
        if (canonical == null) {
            return invalidTotp();
        }

        byte[] codeHash = RecoveryCodes.hash(canonical);
        return recoveryCodes.consume(principalId, codeHash, now)
                .chain(consumed -> {
                    if (consumed != 1) {
                        return invalidTotp();
                    }
                    return audits.record(
                            actor,
                            AuditAction.TOTP_RECOVERY_USED,
                            AUDIT_TARGET_USER,
                            principalId.toString(),
                            AuditDetails.login(login)
                    ).replaceWithVoid();
                })
                .onTermination().invoke(() -> Secrets.wipe(codeHash));
    }

    private static Uni<Void> invalidTotp() {
        return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INVALID_TOTP_CODE));
    }

    private Uni<Void> removeCredentials(UUID principalId, Instant now) {
        return credentials.deleteById(principalId)
                .chain(() -> recoveryCodes.deleteByPrincipalId(principalId))
                .chain(() -> challenges.deleteByPrincipalId(principalId))
                .chain(() -> refreshTokens.revokeAllForPrincipal(
                        principalId, RevokedReason.TOTP_CHANGED, now))
                .replaceWithVoid();
    }

    private Uni<Void> persistRecoveryCodes(UUID principalId, List<String> plaintextCodes) {
        Uni<Void> chain = Uni.createFrom().voidItem();
        for (String plaintext : plaintextCodes) {
            String canonical = RecoveryCodes.canonicalize(plaintext);
            byte[] hash = RecoveryCodes.hash(canonical);
            try {
                TotpRecoveryCode entity = new TotpRecoveryCode();
                entity.setPrincipalId(principalId);
                entity.setCodeHash(hash.clone());
                chain = chain.chain(() -> recoveryCodes.persist(entity).replaceWithVoid());
            } finally {
                Secrets.wipe(hash);
            }
        }
        return chain;
    }

    private String decrypt(TotpCredential credential) {
        return cipher.decrypt(
                credential.getPrincipalId(),
                credential.getSecretCiphertext(),
                credential.getSecretNonce(),
                credential.getMasterKeyVersion()
        );
    }

    private Uni<Principal> verifyPassword(UUID principalId, char[] password) {
        if (password == null || password.length == 0 || password.length > MAX_PASSWORD_LENGTH) {
            return Uni.createFrom().failure(
                    new KeyMasterException(ErrorCode.INVALID_CREDENTIALS, "Invalid current password"));
        }

        return Panache.withSession(() -> principals.findUserWithSecretById(principalId))
                .chain(found -> {
                    if (found == null) {
                        return Uni.createFrom().failure(
                                new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing or invalid user identity"));
                    }
                    return hasher.verify(found.secretHash(), password)
                            .chain(valid -> valid
                                    ? Uni.createFrom().item(found.principal())
                                    : Uni.createFrom().failure(new KeyMasterException(
                                            ErrorCode.INVALID_CREDENTIALS, "Invalid current password")));
                });
    }

    private static UUID requireActor(Actor actor) {
        if (actor == null || actor.userId() == null) {
            return failUnauthorized();
        }
        return actor.userId();
    }

    private static UUID failUnauthorized() {
        throw new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing or invalid user identity");
    }

    private static String toString(char[] code) {
        return code == null ? null : new String(code);
    }

    private static boolean isInvalidTotpCode(Throwable failure) {
        return failure instanceof KeyMasterException e
                && e.hasCode(ErrorCode.INVALID_TOTP_CODE);
    }

    @Scheduled(
            every = "${keymaster.auth.totp.cleanup-interval}",
            identity = "totp-challenge-cleanup",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP
    )
    public Uni<Void> cleanupExpiredChallenges() {
        return Panache.withTransaction(() -> challenges.deleteFinished(clock.instant()))
                .replaceWithVoid()
                .onFailure().invoke(failure -> log.warn("TOTP challenge cleanup failed", failure))
                .onFailure().recoverWithNull();
    }

    public Uni<MasterKeyReencryptionResult> reencryptStaleSecrets() {
        int activeVersion = cipher.activeVersion();
        Set<Integer> oldVersions = cipher.versions().stream()
                .filter(version -> version != activeVersion)
                .collect(Collectors.toUnmodifiableSet());

        return reencryptBatches(activeVersion, oldVersions, new ReencryptTotals(0, 0), 0)
                .chain(totals -> Panache.withSession(
                                () -> credentials.countStaleMasterKeyRows(activeVersion))
                        .map(remaining -> new MasterKeyReencryptionResult(
                                totals.reencrypted(), totals.failed(), remaining)));
    }

    private Uni<ReencryptTotals> reencryptBatches(
            int activeVersion,
            Set<Integer> oldVersions,
            ReencryptTotals totals,
            int batches
    ) {
        if (oldVersions.isEmpty() || batches >= MAX_REENCRYPT_BATCHES) {
            return Uni.createFrom().item(totals);
        }

        return Panache.withTransaction(() -> credentials
                        .lockStaleMasterKeyBatch(activeVersion, oldVersions, REENCRYPT_BATCH_SIZE)
                        .map(this::reencryptRows))
                .chain(batch -> {
                    ReencryptTotals updated = totals.plus(batch);
                    if (batch.processed() < REENCRYPT_BATCH_SIZE) {
                        return Uni.createFrom().item(updated);
                    }
                    return reencryptBatches(activeVersion, oldVersions, updated, batches + 1);
                });
    }

    private ReencryptBatch reencryptRows(List<TotpCredential> rows) {
        int reencrypted = 0;
        int failed = 0;
        for (TotpCredential row : rows) {
            try {
                TotpSecretCipher.EncryptedSecret encrypted = cipher.reencrypt(
                        row.getPrincipalId(),
                        row.getSecretCiphertext(),
                        row.getSecretNonce(),
                        row.getMasterKeyVersion()
                );
                row.setSecretCiphertext(encrypted.ciphertext());
                row.setSecretNonce(encrypted.nonce());
                row.setMasterKeyVersion(encrypted.masterKeyVersion());
                reencrypted++;
            } catch (RuntimeException failure) {
                failed++;
                log.error("Failed to re-encrypt TOTP secret for principal {}: master key version {} is unavailable or invalid",
                        row.getPrincipalId(), row.getMasterKeyVersion());
            }
        }
        return new ReencryptBatch(rows.size(), reencrypted, failed);
    }

    private static final class CodeRejectedException extends RuntimeException {
    }

    private static final class ChallengeRejectedException extends RuntimeException {
    }

    private record ReencryptBatch(int processed, int reencrypted, int failed) {
    }

    private record ReencryptTotals(int reencrypted, int failed) {
        ReencryptTotals plus(ReencryptBatch batch) {
            return new ReencryptTotals(
                    reencrypted + batch.reencrypted(),
                    failed + batch.failed()
            );
        }
    }
}

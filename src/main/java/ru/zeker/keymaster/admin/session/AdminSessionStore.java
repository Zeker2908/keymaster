package ru.zeker.keymaster.admin.session;

import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.admin.view.FlashMessage;
import ru.zeker.keymaster.config.AdminUiConfig;
import ru.zeker.keymaster.domain.entity.AdminSessionEntity;
import ru.zeker.keymaster.domain.key.MasterKeyReencryptionResult;
import ru.zeker.keymaster.repository.AdminSessionRepository;
import ru.zeker.keymaster.util.Secrets;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Slf4j
@ApplicationScoped
public class AdminSessionStore {

    private static final int TOKEN_BYTES = 32;
    private static final int CLEANUP_BATCH_SIZE = 500;
    private static final int REENCRYPT_BATCH_SIZE = 50;
    private static final int MAX_REENCRYPT_BATCHES = 20;
    private static final Duration TOUCH_INTERVAL = Duration.ofSeconds(30);
    private static final Pattern SESSION_ID_FORMAT = Pattern.compile("^[A-Za-z0-9_-]{43}$");

    private final AdminSessionRepository repository;
    private final AdminSessionCipher cipher;
    private final AdminUiConfig config;
    private final SecureRandom random;
    private final Clock clock;

    public AdminSessionStore(
            AdminSessionRepository repository,
            AdminSessionCipher cipher,
            AdminUiConfig config,
            SecureRandom random,
            Clock clock
    ) {
        this.repository = repository;
        this.cipher = cipher;
        this.config = config;
        this.random = random;
        this.clock = clock;
    }

    public record Registration(AdminSession session, List<AdminSession> expired) {
        public Registration {
            expired = List.copyOf(expired);
        }
    }

    public String newToken() {
        byte[] raw = new byte[TOKEN_BYTES];
        random.nextBytes(raw);
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        } finally {
            Secrets.wipe(raw);
        }
    }

    public String hashSessionId(String rawSessionId) {
        if (rawSessionId == null || !SESSION_ID_FORMAT.matcher(rawSessionId).matches()) {
            return null;
        }
        return Secrets.sha256Hex(rawSessionId);
    }

    public Uni<Optional<AdminSession>> find(String rawSessionId) {
        String hash = hashSessionId(rawSessionId);
        if (hash == null) {
            return Uni.createFrom().item(Optional.empty());
        }
        return Panache.withSession(() -> repository.findById(hash))
                .flatMap(entity -> {
                    if (entity == null) {
                        return Uni.createFrom().item(Optional.empty());
                    }
                    try {
                        return Uni.createFrom().item(Optional.of(toSession(entity)));
                    } catch (RuntimeException failure) {
                        log.warn("Admin UI session record is unreadable; removing it: sessionIdHashPrefix={}",
                                hash.substring(0, 12));
                        return Panache.withTransaction(() -> repository.deleteById(hash))
                                .replaceWith(Optional.empty());
                    }
                });
    }

    public Uni<Optional<AdminSession>> remove(String rawSessionId) {
        return removeByHash(hashSessionId(rawSessionId));
    }

    public Uni<Optional<AdminSession>> removeByHash(String sessionIdHash) {
        if (sessionIdHash == null) {
            return Uni.createFrom().item(Optional.empty());
        }
        return Panache.withTransaction(() -> repository.lockSession(sessionIdHash)
                .chain(entity -> {
                    if (entity == null) {
                        return Uni.createFrom().item(Optional.<AdminSession>empty());
                    }
                    Optional<AdminSession> removed;
                    try {
                        removed = Optional.of(toSession(entity));
                    } catch (RuntimeException failure) {
                        log.warn("Admin UI session record was unreadable while removing it");
                        removed = Optional.empty();
                    }
                    return repository.delete(entity).replaceWith(removed);
                }));
    }

    public Uni<Registration> register(AdminSession session) {
        Instant now = clock.instant();
        return Panache.withTransaction(() -> repository.lockRegistration()
                .chain(() -> repository.lockExpired(now, CLEANUP_BATCH_SIZE))
                .chain(this::removeLockedExpired)
                .chain(expired -> repository.countLive(now)
                        .chain(count -> {
                            if (count >= config.maxSessions()) {
                                return Uni.createFrom().failure(new AdminSessionLimitException());
                            }
                            AdminSessionEntity entity = toEntity(session);
                            return repository.persist(entity)
                                    .replaceWith(new Registration(session, expired));
                        })));
    }

    public <T> Uni<T> withLockedSession(
            String sessionIdHash,
            Function<AdminSession, Uni<T>> action
    ) {
        if (sessionIdHash == null) {
            return Uni.createFrom().failure(
                    new AdminAuthenticationException("Authentication required"));
        }
        return Panache.withTransaction(() -> repository.lockSession(sessionIdHash)
                .chain(entity -> {
                    if (entity == null) {
                        return Uni.createFrom().failure(
                                new AdminAuthenticationException("Authentication required"));
                    }
                    AdminSession current;
                    try {
                        current = toSession(entity);
                    } catch (RuntimeException failure) {
                        log.warn("Admin UI session record became unreadable during locked update");
                        return Uni.createFrom().failure(
                                new AdminAuthenticationException("Authentication required"));
                    }
                    String originalAccess = current.accessToken();
                    String originalRefresh = current.refreshToken();
                    String originalCsrf = current.csrfToken();
                    return action.apply(current)
                            .map(result -> {
                                persistChanges(entity, current,
                                        originalAccess, originalRefresh, originalCsrf);
                                return result;
                            });
                }));
    }

    public Uni<List<AdminSession>> purgeExpired(Instant now) {
        return Panache.withTransaction(() -> repository.lockExpired(now, CLEANUP_BATCH_SIZE)
                .chain(this::removeLockedExpired));
    }

    public Uni<Void> touch(AdminSession session, Instant now) {
        if (Duration.between(session.lastSeenAt(), now).compareTo(TOUCH_INTERVAL) < 0) {
            return Uni.createFrom().voidItem();
        }
        return Panache.withTransaction(() -> repository.touch(session.sessionIdHash(), now))
                .invoke(updated -> {
                    if (updated > 0) {
                        session.touch(now);
                    }
                })
                .replaceWithVoid();
    }

    public Uni<Boolean> setFlash(String sessionIdHash, FlashMessage message) {
        return Panache.withTransaction(() -> repository.setFlash(
                        sessionIdHash, message.type(), message.message()))
                .map(updated -> updated > 0);
    }

    public Uni<Optional<FlashMessage>> consumeFlash(String sessionIdHash) {
        return Panache.withTransaction(() -> repository.lockSession(sessionIdHash)
                .chain(entity -> {
                    if (entity == null
                            || entity.getFlashType() == null
                            || entity.getFlashMessage() == null) {
                        return Uni.createFrom().item(Optional.<FlashMessage>empty());
                    }
                    FlashMessage message = new FlashMessage(
                            entity.getFlashType(),
                            entity.getFlashMessage()
                    );
                    entity.setFlashType(null);
                    entity.setFlashMessage(null);
                    return Uni.createFrom().item(Optional.of(message));
                }));
    }

    public Uni<Void> clear() {
        return Panache.withTransaction(() -> repository.deleteAll())
                .replaceWithVoid();
    }

    public Uni<Long> count() {
        return Panache.withSession(() -> repository.count());
    }

    public Uni<MasterKeyReencryptionResult> reencryptStaleSessions() {
        int activeVersion = cipher.activeVersion();
        Set<Integer> oldVersions = cipher.versions().stream()
                .filter(version -> version != activeVersion)
                .collect(Collectors.toUnmodifiableSet());
        Instant now = clock.instant();

        return reencryptBatches(activeVersion, oldVersions, now, new ReencryptTotals(0, 0), 0)
                .chain(totals -> Panache.withSession(
                                () -> repository.countStaleMasterKeyRows(activeVersion, now))
                        .map(remaining -> new MasterKeyReencryptionResult(
                                totals.reencrypted(), totals.failed(), remaining)));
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
                        repository.lockStaleMasterKeyBatch(
                                        activeVersion, oldVersions, now, REENCRYPT_BATCH_SIZE)
                                .map(this::reencryptRows))
                .chain(batch -> {
                    ReencryptTotals updated = totals.plus(batch);
                    if (batch.processed() < REENCRYPT_BATCH_SIZE) {
                        return Uni.createFrom().item(updated);
                    }
                    return reencryptBatches(activeVersion, oldVersions, now, updated, batches + 1);
                });
    }

    private ReencryptBatch reencryptRows(List<AdminSessionEntity> rows) {
        int reencrypted = 0;
        int failed = 0;
        for (AdminSessionEntity row : rows) {
            try {
                AdminSessionCipher.EncryptedSecrets encrypted = cipher.reencrypt(
                        row.getId(),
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
                log.error("Failed to re-encrypt admin session {}: master key version {} is unavailable or invalid",
                        row.getId().substring(0, 12), row.getMasterKeyVersion());
            }
        }
        return new ReencryptBatch(rows.size(), reencrypted, failed);
    }

    private Uni<List<AdminSession>> removeLockedExpired(List<AdminSessionEntity> entities) {
        if (entities.isEmpty()) {
            return Uni.createFrom().item(List.of());
        }

        List<AdminSession> removed = new ArrayList<>(entities.size());
        Uni<Void> chain = Uni.createFrom().voidItem();
        for (AdminSessionEntity entity : entities) {
            try {
                removed.add(toSession(entity));
            } catch (RuntimeException failure) {
                log.warn("Expired admin UI session record is unreadable; removing without refresh-token revocation");
            }
            chain = chain.chain(() -> repository.delete(entity));
        }
        List<AdminSession> snapshot = List.copyOf(removed);
        return chain.replaceWith(snapshot);
    }

    private AdminSessionEntity toEntity(AdminSession session) {
        AdminSessionCipher.EncryptedSecrets encrypted = cipher.encrypt(
                session.sessionIdHash(),
                new AdminSessionSecrets(
                        session.accessToken(),
                        session.refreshToken(),
                        session.csrfToken()
                )
        );

        AdminSessionEntity entity = new AdminSessionEntity();
        entity.setId(session.sessionIdHash());
        entity.setPrincipalId(session.userId());
        entity.setLogin(session.login());
        entity.setSecretCiphertext(encrypted.ciphertext());
        entity.setSecretNonce(encrypted.nonce());
        entity.setMasterKeyVersion(encrypted.masterKeyVersion());
        entity.setCreatedAt(session.createdAt());
        entity.setLastSeenAt(session.lastSeenAt());
        entity.setAccessExpiresAt(session.accessExpiresAt());
        entity.setRefreshExpiresAt(session.refreshExpiresAt());
        entity.setRefreshAbsoluteExpiresAt(session.refreshAbsoluteExpiresAt());
        entity.setExpiresAt(session.expiresAt());
        return entity;
    }

    private AdminSession toSession(AdminSessionEntity entity) {
        AdminSessionSecrets secrets = cipher.decrypt(
                entity.getId(),
                entity.getSecretCiphertext(),
                entity.getSecretNonce(),
                entity.getMasterKeyVersion()
        );

        return new AdminSession(
                entity.getId(),
                entity.getPrincipalId(),
                entity.getLogin(),
                List.of(),
                secrets.accessToken(),
                entity.getAccessExpiresAt(),
                secrets.refreshToken(),
                entity.getRefreshExpiresAt(),
                entity.getRefreshAbsoluteExpiresAt(),
                entity.getExpiresAt(),
                secrets.csrfToken(),
                entity.getCreatedAt(),
                entity.getLastSeenAt()
        );
    }

    private void persistChanges(
            AdminSessionEntity entity,
            AdminSession session,
            String originalAccess,
            String originalRefresh,
            String originalCsrf
    ) {
        if (!Objects.equals(originalAccess, session.accessToken())
                || !Objects.equals(originalRefresh, session.refreshToken())
                || !Objects.equals(originalCsrf, session.csrfToken())) {
            AdminSessionCipher.EncryptedSecrets encrypted = cipher.encrypt(
                    session.sessionIdHash(),
                    new AdminSessionSecrets(
                            session.accessToken(),
                            session.refreshToken(),
                            session.csrfToken()
                    )
            );
            entity.setSecretCiphertext(encrypted.ciphertext());
            entity.setSecretNonce(encrypted.nonce());
            entity.setMasterKeyVersion(encrypted.masterKeyVersion());
        }
        entity.setAccessExpiresAt(session.accessExpiresAt());
        entity.setRefreshExpiresAt(session.refreshExpiresAt());
        entity.setLastSeenAt(session.lastSeenAt());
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

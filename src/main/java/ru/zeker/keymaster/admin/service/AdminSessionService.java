package ru.zeker.keymaster.admin.service;

import io.quarkus.scheduler.Scheduled;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.admin.session.AdminAuthenticationException;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionLimitException;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.config.AdminUiConfig;
import ru.zeker.keymaster.config.RefreshConfig;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.dto.request.TotpLoginRequest;
import ru.zeker.keymaster.dto.response.TokensResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.AuthService;
import ru.zeker.keymaster.service.LoginNormalizer;
import ru.zeker.keymaster.service.PrincipalService;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Slf4j
@ApplicationScoped
public class AdminSessionService {

    private final AdminSessionStore store;
    private final AdminTokenService tokens;
    private final AuthService auth;
    private final PrincipalService principals;
    private final RefreshConfig refreshConfig;
    private final AdminUiConfig config;
    private final Clock clock;

    public AdminSessionService(
            AdminSessionStore store,
            AdminTokenService tokens,
            AuthService auth,
            PrincipalService principals,
            RefreshConfig refreshConfig,
            AdminUiConfig config,
            Clock clock
    ) {
        this.store = store;
        this.tokens = tokens;
        this.auth = auth;
        this.principals = principals;
        this.refreshConfig = refreshConfig;
        this.config = config;
        this.clock = clock;
    }

    public record CreatedSession(String rawSessionId, AdminSession session) {
    }

    public sealed interface LoginResult permits LoginResult.Session, LoginResult.TotpChallenge {
        record Session(CreatedSession created) implements LoginResult {
        }

        record TotpChallenge(String challengeId, long expiresInSeconds) implements LoginResult {
        }
    }

    public Uni<LoginResult> login(LoginRequest request, String clientIp, String requestId) {
        String normalizedLogin = LoginNormalizer.normalize(request.login());
        Actor actor = new Actor(null, requestId, clientIp);
        Uni<AuthService.LoginResult> login;
        try {
            login = auth.login(actor, request);
        } catch (RuntimeException e) {
            Secrets.wipe(request.password());
            return Uni.createFrom().failure(e);
        }

        return login
                .chain(result -> switch (result) {
                    case AuthService.LoginResult.Tokens tokens -> principals.getByLogin(request.login())
                            .chain(subject -> createSession(normalizedLogin, tokens.tokens(), subject))
                            .map(created -> (LoginResult) new LoginResult.Session(created));
                    case AuthService.LoginResult.TotpChallenge challenge -> Uni.createFrom().item(
                            new LoginResult.TotpChallenge(
                                    challenge.challengeId(),
                                    challenge.expiresInSeconds()
                            ));
                })
                .onTermination().invoke(() -> Secrets.wipe(request.password()));
    }

    public Uni<CreatedSession> completeTotp(
            String challengeId,
            String code,
            String clientIp,
            String requestId
    ) {
        char[] codeChars = code == null ? null : code.toCharArray();
        Actor actor = new Actor(null, requestId, clientIp);
        Uni<AuthService.SignedIn> authenticated;
        try {
            authenticated = auth.loginTotp(actor, new TotpLoginRequest(challengeId, codeChars));
        } catch (RuntimeException e) {
            Secrets.wipe(codeChars);
            return Uni.createFrom().failure(e);
        }

        return authenticated
                .chain(result -> createSession(
                        LoginNormalizer.normalize(result.login()),
                        result.tokens(),
                        result.subject()
                ))
                .onTermination().invoke(() -> Secrets.wipe(codeChars));
    }

    private Uni<CreatedSession> createSession(
            String login,
            TokensResponse response,
            Subject subject
    ) {
        if (subject == null) {
            return quietLogout(response.refreshToken())
                    .chain(() -> Uni.createFrom().failure(
                            new KeyMasterException(ErrorCode.UNAUTHORIZED)));
        }

        if (!subject.roles().contains(Role.ADMIN_ROLE)) {
            log.warn("Admin UI login denied: user has no admin role, userId={}", subject.userId());
            return quietLogout(response.refreshToken())
                    .chain(() -> Uni.createFrom().failure(
                            new KeyMasterException(ErrorCode.FORBIDDEN, "Admin role required")));
        }

        return registerSession(login, response, subject);
    }

    private Uni<CreatedSession> registerSession(
            String login,
            TokensResponse response,
            Subject subject
    ) {
        Instant now = clock.instant();
        Instant expiresAt = earliest(
                now.plus(config.sessionTtl()),
                now.plus(refreshConfig.absoluteTtl())
        );
        Instant refreshExpiresAt = earliest(
                now.plus(refreshConfig.ttl()),
                now.plus(refreshConfig.absoluteTtl()),
                expiresAt
        );

        String rawSessionId = store.newToken();
        String csrfToken = store.newToken();
        AdminSession session = new AdminSession(
                store.hashSessionId(rawSessionId),
                subject.userId(),
                login,
                subject.roles(),
                response.accessToken(),
                now.plusSeconds(response.expiresIn()),
                response.refreshToken(),
                refreshExpiresAt,
                now.plus(refreshConfig.absoluteTtl()),
                expiresAt,
                csrfToken,
                now,
                now
        );

        return store.register(session)
                .chain(registration -> revokeExpiredQuietly(registration.expired())
                        .invoke(() -> log.info("Admin UI session created: userId={}", subject.userId()))
                        .replaceWith(new CreatedSession(rawSessionId, registration.session())))
                .onFailure().recoverWithUni(failure -> {
                    if (failure instanceof AdminSessionLimitException) {
                        log.warn("Admin UI session limit reached: maxSessions={}", config.maxSessions());
                        return quietLogout(response.refreshToken())
                                .chain(() -> Uni.createFrom().failure(
                                        new KeyMasterException(ErrorCode.SERVICE_OVERLOADED)));
                    }
                    return quietLogout(response.refreshToken())
                            .chain(() -> Uni.createFrom().failure(failure));
                });
    }

    public Uni<AdminRequestContext> authenticate(String rawSessionId, String requestId, String clientIp) {
        return store.find(rawSessionId)
                .chain(found -> {
                    if (found.isEmpty()) {
                        return Uni.createFrom().failure(
                                new AdminAuthenticationException("Authentication required"));
                    }

                    AdminSession session = found.get();
                    Instant now = clock.instant();
                    if (session.isExpired(now)) {
                        return removeSessionAndFail(session, "Session expired");
                    }

                    return principals.getSubjectById(session.userId())
                            .chain(subject -> {
                                if (subject == null || !subject.roles().contains(Role.ADMIN_ROLE)) {
                                    log.warn("Admin UI authentication denied: principal is inactive or not admin, userId={}",
                                            session.userId());
                                    return removeSessionAndFail(session, "Authentication required");
                                }

                                session.updateRoles(subject.roles());
                                return store.touch(session, clock.instant())
                                        .chain(() -> tokens.ensureFreshAccessToken(session))
                                        .chain(updated -> {
                                            if (updated.isExpired(clock.instant())) {
                                                return removeSessionAndFail(updated, "Session expired");
                                            }
                                            return Uni.createFrom().item(new AdminRequestContext(
                                                    updated,
                                                    new Actor(updated.userId(), requestId, clientIp)));
                                        })
                                        .onFailure().recoverWithUni(failure ->
                                                handleRefreshFailure(session, failure));
                            });
                });
    }

    private Uni<AdminRequestContext> removeSessionAndFail(AdminSession session, String message) {
        return store.removeByHash(session.sessionIdHash())
                .chain(removed -> quietLogout(latestRefreshToken(removed, session)))
                .chain(() -> Uni.createFrom().failure(
                        new AdminAuthenticationException(message)));
    }

    private Uni<AdminRequestContext> handleRefreshFailure(AdminSession session, Throwable failure) {
        if (failure instanceof KeyMasterException keyMaster) {
            if (keyMaster.hasCode(ErrorCode.INVALID_REFRESH_TOKEN)
                    || keyMaster.hasCode(ErrorCode.UNAUTHORIZED)
                    || keyMaster.hasCode(ErrorCode.FORBIDDEN)
                    || keyMaster.hasCode(ErrorCode.INVALID_CREDENTIALS)) {
                log.info("Admin UI session invalidated after refresh failure: userId={}", session.userId());
                return store.removeByHash(session.sessionIdHash())
                        .chain(removed -> quietLogout(latestRefreshToken(removed, session)))
                        .chain(() -> Uni.createFrom().failure(
                                new AdminAuthenticationException("Session expired")));
            }
        }

        if (failure instanceof AdminAuthenticationException authenticationException) {
            return Uni.createFrom().failure(authenticationException);
        }

        return Uni.createFrom().failure(failure);
    }

    public Uni<Boolean> isLocallyActive(String rawSessionId) {
        return store.find(rawSessionId)
                .map(found -> found
                        .filter(session -> !session.isExpired(clock.instant()))
                        .isPresent());
    }

    public Uni<Void> logout(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()) {
            return Uni.createFrom().voidItem();
        }

        return store.remove(rawSessionId)
                .chain(found -> {
                    if (found.isEmpty()) {
                        return Uni.createFrom().voidItem();
                    }
                    AdminSession session = found.get();
                    log.info("Admin UI logout: userId={}", session.userId());
                    return quietLogout(session.refreshToken());
                });
    }

    public Uni<Void> logoutQuietly(String rawSessionId) {
        return logout(rawSessionId).onFailure().recoverWithUni(failure -> {
            log.warn("Admin UI logout cleanup failed");
            return Uni.createFrom().voidItem();
        });
    }

    public Uni<Void> endLocalSession(String rawSessionId) {
        if (rawSessionId == null || rawSessionId.isBlank()) {
            return Uni.createFrom().voidItem();
        }
        return store.remove(rawSessionId).replaceWithVoid();
    }

    @Scheduled(every = "${keymaster.admin-ui.cleanup-interval}")
    public Uni<Void> cleanupExpired() {
        if (!config.enabled()) {
            return Uni.createFrom().voidItem();
        }

        Instant now = clock.instant();
        return store.purgeExpired(now)
                .chain(removed -> {
                    if (removed.isEmpty()) {
                        return Uni.createFrom().voidItem();
                    }
                    return revokeExpiredQuietly(removed)
                            .invoke(() -> log.info("Purged {} expired admin UI session(s)", removed.size()));
                });
    }

    private Uni<Void> revokeExpiredQuietly(List<AdminSession> sessions) {
        Uni<Void> chain = Uni.createFrom().voidItem();
        for (AdminSession session : sessions) {
            chain = chain.chain(() -> quietLogout(session.refreshToken()));
        }
        return chain;
    }

    private static String latestRefreshToken(Optional<AdminSession> removed, AdminSession fallback) {
        return removed.map(AdminSession::refreshToken).orElse(fallback.refreshToken());
    }

    private Uni<Void> quietLogout(String refreshToken) {
        try {
            return auth.logout(refreshToken).onFailure().recoverWithUni(failure -> {
                log.warn("Admin UI refresh token revocation failed");
                return Uni.createFrom().voidItem();
            });
        } catch (RuntimeException e) {
            log.warn("Admin UI refresh token revocation failed");
            return Uni.createFrom().voidItem();
        }
    }

    private static Instant earliest(Instant... instants) {
        Instant min = instants[0];
        for (int i = 1; i < instants.length; i++) {
            if (instants[i].isBefore(min)) {
                min = instants[i];
            }
        }
        return min;
    }
}

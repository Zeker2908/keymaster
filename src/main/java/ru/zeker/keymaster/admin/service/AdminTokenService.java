package ru.zeker.keymaster.admin.service;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.admin.session.AdminSessionStore;
import ru.zeker.keymaster.config.AdminUiConfig;
import ru.zeker.keymaster.config.RefreshConfig;
import ru.zeker.keymaster.dto.response.TokensResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.AuthService;

import java.time.Clock;
import java.time.Instant;

@ApplicationScoped
public class AdminTokenService {

    private final AuthService auth;
    private final AdminSessionStore store;
    private final RefreshConfig refreshConfig;
    private final AdminUiConfig config;
    private final Clock clock;

    public AdminTokenService(
            AuthService auth,
            AdminSessionStore store,
            RefreshConfig refreshConfig,
            AdminUiConfig config,
            Clock clock
    ) {
        this.auth = auth;
        this.store = store;
        this.refreshConfig = refreshConfig;
        this.config = config;
        this.clock = clock;
    }

    public Uni<AdminSession> ensureFreshAccessToken(AdminSession session) {
        Instant now = clock.instant();
        if (!session.needsAccessRefresh(now, config.accessRefreshLeeway())) {
            return Uni.createFrom().item(session);
        }

        return store.withLockedSession(session.sessionIdHash(), locked -> {
                    locked.updateRoles(session.roles());
                    Instant lockedNow = clock.instant();
                    if (locked.isExpired(lockedNow)
                            || !locked.needsAccessRefresh(lockedNow, config.accessRefreshLeeway())) {
                        return Uni.createFrom().item(RefreshOutcome.success(locked));
                    }

                    String oldRefreshToken = locked.refreshToken();
                    if (oldRefreshToken == null || oldRefreshToken.isBlank()) {
                        return Uni.createFrom().item(RefreshOutcome.failure(
                                new KeyMasterException(ErrorCode.INVALID_REFRESH_TOKEN)));
                    }

                    return auth.refresh(oldRefreshToken)
                            .map(tokens -> {
                                applyTokens(locked, tokens, clock.instant());
                                return RefreshOutcome.success(locked);
                            })
                            .onFailure().recoverWithItem(failure ->
                                    RefreshOutcome.failure(failure));
                })
                .chain(outcome -> outcome.failure() == null
                        ? Uni.createFrom().item(outcome.session())
                        : Uni.createFrom().failure(outcome.failure()));
    }

    private void applyTokens(AdminSession session, TokensResponse tokens, Instant now) {
        Instant accessExpiresAt = now.plusSeconds(tokens.expiresIn());
        Instant refreshExpiresAt = earliest(
                now.plus(refreshConfig.ttl()),
                session.refreshAbsoluteExpiresAt(),
                session.expiresAt()
        );

        session.updateTokens(
                tokens.accessToken(),
                accessExpiresAt,
                tokens.refreshToken(),
                refreshExpiresAt
        );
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

    private record RefreshOutcome(AdminSession session, Throwable failure) {
        static RefreshOutcome success(AdminSession session) {
            return new RefreshOutcome(session, null);
        }

        static RefreshOutcome failure(Throwable failure) {
            return new RefreshOutcome(null, failure);
        }
    }
}

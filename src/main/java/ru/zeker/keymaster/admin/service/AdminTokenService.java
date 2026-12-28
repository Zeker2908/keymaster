package ru.zeker.keymaster.admin.service;

import io.smallrye.mutiny.Uni;
import io.vertx.core.Context;
import io.vertx.core.Vertx;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.config.AdminUiConfig;
import ru.zeker.keymaster.config.RefreshConfig;
import ru.zeker.keymaster.dto.response.TokensResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.AuthService;

import java.time.Clock;
import java.time.Instant;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

@ApplicationScoped
public class AdminTokenService {

    private final AuthService auth;
    private final RefreshConfig refreshConfig;
    private final AdminUiConfig config;
    private final Clock clock;

    public AdminTokenService(
            AuthService auth,
            RefreshConfig refreshConfig,
            AdminUiConfig config,
            Clock clock
    ) {
        this.auth = auth;
        this.refreshConfig = refreshConfig;
        this.config = config;
        this.clock = clock;
    }

    public Uni<String> ensureFreshAccessToken(AdminSession session) {
        Instant now = clock.instant();
        if (!session.needsAccessRefresh(now, config.accessRefreshLeeway())) {
            return Uni.createFrom().item(session.accessToken());
        }

        Context callerContext = Vertx.currentContext();
        while (true) {
            CompletableFuture<Void> inFlight = session.refreshInFlight().get();
            if (inFlight != null) {
                return awaitRefresh(session, inFlight, callerContext);
            }

            now = clock.instant();
            if (!session.needsAccessRefresh(now, config.accessRefreshLeeway())) {
                return Uni.createFrom().item(session.accessToken());
            }

            CompletableFuture<Void> gate = new CompletableFuture<>();
            if (!session.refreshInFlight().compareAndSet(null, gate)) {
                continue;
            }
            return leadRefresh(session, gate);
        }
    }

    private Uni<String> leadRefresh(AdminSession session, CompletableFuture<Void> gate) {
        Uni<String> refresh;
        try {
            refresh = performRefresh(session);
        } catch (RuntimeException e) {
            session.refreshInFlight().compareAndSet(gate, null);
            gate.completeExceptionally(e);
            return Uni.createFrom().failure(e);
        }

        return refresh
                .onItemOrFailure().transformToUni((token, failure) -> {
                    if (failure != null) {
                        session.refreshInFlight().compareAndSet(gate, null);
                        gate.completeExceptionally(failure);
                        return Uni.createFrom().failure(failure);
                    }
                    gate.complete(null);
                    session.refreshInFlight().compareAndSet(gate, null);
                    return Uni.createFrom().item(token);
                });
    }

    private Uni<String> awaitRefresh(AdminSession session, CompletableFuture<Void> gate, Context callerContext) {
        return Uni.createFrom().emitter(emitter -> {
            gate.whenComplete((ignored, failure) -> {
                Runnable signal = () -> {
                    if (failure != null) {
                        emitter.fail(failure);
                    } else {
                        emitter.complete(session.accessToken());
                    }
                };
                if (callerContext != null && Vertx.currentContext() != callerContext) {
                    callerContext.runOnContext(ignoredVoid -> signal.run());
                } else {
                    signal.run();
                }
            });
        });
    }

    private Uni<String> performRefresh(AdminSession session) {
        String oldRefreshToken = session.refreshToken();
        if (oldRefreshToken == null || oldRefreshToken.isBlank()) {
            return Uni.createFrom().failure(
                    new KeyMasterException(ErrorCode.INVALID_REFRESH_TOKEN));
        }

        return auth.refresh(oldRefreshToken)
                .map(tokens -> applyTokens(session, tokens));
    }

    private String applyTokens(AdminSession session, TokensResponse tokens) {
        Instant now = clock.instant();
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
        return tokens.accessToken();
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

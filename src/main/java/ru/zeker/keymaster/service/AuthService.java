package ru.zeker.keymaster.service;

import com.nimbusds.jwt.JWT;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.vertx.VertxContextSupport;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.RevokedReason;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.dto.response.TokensResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.TooManyRequestsException;
import ru.zeker.keymaster.service.jwt.AccessTokenFactory;
import ru.zeker.keymaster.service.jwt.RefreshTokenService;
import ru.zeker.keymaster.service.jwt.Rotation;
import ru.zeker.keymaster.service.key.ActiveKeyResolver;
import ru.zeker.keymaster.service.metrics.LoginMetrics;
import ru.zeker.keymaster.service.password.PasswordHasher;
import ru.zeker.keymaster.service.throttle.LoginThrottle;
import ru.zeker.keymaster.service.throttle.ThrottleTicket;
import ru.zeker.keymaster.util.Secrets;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class AuthService {

    private static final int MAX_PASSWORD_LENGTH = 128;

    private final ActiveKeyResolver resolver;
    private final AccessTokenFactory tokenFactory;
    private final RefreshTokenService refreshTokens;
    private final PrincipalService principals;
    private final PasswordHasher hasher;
    private final LoginMetrics metrics;
    private final LoginThrottle throttle;
    private final Clock clock;

    private volatile String dummyHash;

    void onStart(@Observes StartupEvent e) throws Throwable {
        dummyHash = VertxContextSupport.subscribeAndAwait(
                () -> hasher.hash(UUID.randomUUID().toString().toCharArray()).ifNoItem()
                        .after(Consts.SECONDS_30)
                        .fail()
        );
    }

    public Uni<TokensResponse> login(Actor actor, LoginRequest request) {
        ThrottleTicket ticket;

        try {
            ticket = throttle.acquire(actor.clientIp(), request.login());
        } catch (TooManyRequestsException e) {
            log.debug("Login rate limit exceeded: requestId={}, retryAfter={}s",
                    actor.requestId(), retryAfterSeconds(e));
            return Uni.createFrom().failure(e);
        } catch (KeyMasterException e) {
            if (e.getCode() == ErrorCode.INVALID_CREDENTIALS) {
                metrics.failure();
            }
            return Uni.createFrom().failure(e);
        } catch (RuntimeException e) {
            return Uni.createFrom().failure(e);
        }

        if (!hasAcceptablePassword(request.password())) {
            metrics.failure();
            Secrets.wipe(request.password());
            return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INVALID_CREDENTIALS));
        }

        return doLogin(request)
                .onItem().invoke(() -> {
                    ticket.success();
                    metrics.success();
                })
                .onFailure(failure -> !isInvalidCredentials(failure)).invoke(ticket::refund);
    }

    public Uni<TokensResponse> refresh(String refreshToken) {
        Instant now = clock.instant();

        return refreshTokens.rotate(refreshToken, now)
                .chain(rotation -> switch (rotation) {
                    case Rotation.Rotated rotated -> issueRefreshedTokens(rotated, now);
                    case Rotation.Reused reused -> {
                        log.warn("Refresh token reuse rejected: userId={}, sessionId={}",
                                reused.principalId(), reused.sessionId());
                        yield invalidRefresh();
                    }
                    case Rotation.Invalid ignored -> invalidRefresh();
                });
    }

    public Uni<Void> logout(String refreshToken) {
        log.info("Logout requested");
        return refreshTokens.revoke(refreshToken, RevokedReason.LOGOUT, clock.instant());
    }

    public Uni<Void> logoutAll(String refreshToken) {
        log.info("Logout all sessions requested");
        return refreshTokens.revokeAll(refreshToken, RevokedReason.LOGOUT, clock.instant());
    }

    private Uni<TokensResponse> doLogin(LoginRequest request) {
        return principals.getByLogin(request.login())
                .chain(subject -> {
                    String hash = subject != null ? subject.secretHash() : dummyHash;
                    return hasher.verify(hash, request.password())
                            .chain(valid -> {
                                if (subject == null || !valid) {
                                    metrics.failure();
                                    log.warn("Login failed: userId={}", subject != null ? subject.userId() : null);

                                    return Uni.createFrom().failure(
                                            new KeyMasterException(ErrorCode.INVALID_CREDENTIALS)
                                    );
                                }

                                return issueTokens(subject);
                            });
                });
    }

    private Uni<TokensResponse> issueTokens(Subject subject) {
        Instant now = clock.instant();
        return resolver.activeKey(now)
                .chain(key -> {
                    JWT accessToken = tokenFactory.issue(key, subject, now);
                    return refreshTokens.issue(subject.userId(), now)
                            .map(refreshToken -> TokensResponse.of(
                                    accessToken.serialize(), refreshToken, tokenFactory.ttl()));
                })
                .invoke(() -> log.info("Login succeeded: userId={}", subject.userId()));
    }

    private Uni<TokensResponse> issueRefreshedTokens(Rotation.Rotated rotated, Instant now) {
        return principals.getSubjectById(rotated.principalId())
                .chain(subject -> {
                    if (subject == null) {
                        log.warn("Refresh token belongs to an unavailable principal: userId={}, sessionId={}",
                                rotated.principalId(), rotated.sessionId());
                        return invalidRefresh();
                    }

                    return issueAccessToken(subject, rotated.newToken(), now);
                })
                .invoke(() -> log.info("Refresh succeeded: userId={}, sessionId={}",
                        rotated.principalId(), rotated.sessionId()));
    }

    private Uni<TokensResponse> issueAccessToken(Subject subject, String refreshToken, Instant now) {
        return resolver.activeKey(now)
                .map(key -> tokenFactory.issue(key, subject, now))
                .map(accessToken -> TokensResponse.of(
                        accessToken.serialize(), refreshToken, tokenFactory.ttl()));
    }

    private static Uni<TokensResponse> invalidRefresh() {
        return Uni.createFrom().failure(new KeyMasterException(ErrorCode.INVALID_REFRESH_TOKEN));
    }

    private static boolean isInvalidCredentials(Throwable failure) {
        return failure instanceof KeyMasterException exception
                && exception.getCode() == ErrorCode.INVALID_CREDENTIALS;
    }

    private static boolean hasAcceptablePassword(char[] password) {
        if (password == null || password.length == 0) {
            return false;
        }

        char[] copy = password.clone();
        char[] normalized = Secrets.normalize(copy);

        try {
            return normalized.length > 0 && normalized.length <= MAX_PASSWORD_LENGTH;
        } finally {
            Secrets.wipe(normalized);
        }
    }

    private static long retryAfterSeconds(TooManyRequestsException exception) {
        Duration retryAfter = exception.getRetryAfter();
        if (retryAfter == null || retryAfter.isZero() || retryAfter.isNegative()) {
            return 1;
        }
        return Math.max(1, (retryAfter.toMillis() + 999) / 1000);
    }
}

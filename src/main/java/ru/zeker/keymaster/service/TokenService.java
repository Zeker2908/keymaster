package ru.zeker.keymaster.service;

import com.nimbusds.jwt.JWT;
import io.quarkus.hibernate.reactive.panache.Panache;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.domain.oauth.ClientSecrets;
import ru.zeker.keymaster.domain.oauth.TokenRequest;
import ru.zeker.keymaster.dto.response.OAuth2Response;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.OAuth2ErrorCode;
import ru.zeker.keymaster.exception.OAuth2Exception;
import ru.zeker.keymaster.repository.PrincipalRepository;
import ru.zeker.keymaster.service.jwt.AccessTokenFactory;
import ru.zeker.keymaster.service.key.ActiveKeyResolver;
import ru.zeker.keymaster.service.throttle.ThrottleTicket;
import ru.zeker.keymaster.service.throttle.TokenThrottle;

import java.time.Clock;
import java.time.Instant;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class TokenService {

    private static final String DUMMY_SECRET_HASH = "0".repeat(64);

    private final PrincipalRepository principals;
    private final TokenThrottle throttle;
    private final ActiveKeyResolver resolver;
    private final AccessTokenFactory tokenFactory;
    private final Clock clock;

    public Uni<OAuth2Response> issue(Actor actor, TokenRequest request) {
        String clientId = request.credentials().clientId();
        String clientSecret = request.credentials().clientSecret();

        ThrottleTicket ticket;
        try {
            ticket = throttle.acquire(actor.clientIp(), clientId);
        } catch (RuntimeException e) {
            return Uni.createFrom().failure(e);
        }

        return Panache.withSession(() -> principals.findClientSubjectByLogin(clientId))
                .chain(subject -> authenticate(subject, clientSecret))
                .onItem().invoke(() -> {
                    ticket.success();
                    log.info("Client token issued: clientId={}", clientId);
                })
                .onFailure(failure -> !isInvalidClient(failure)).invoke(ticket::refund)
                .onFailure().transform(TokenService::toOAuthError);
    }

    private Uni<OAuth2Response> authenticate(Subject subject, String clientSecret) {
        String expectedHash = subject != null ? subject.secretHash() : DUMMY_SECRET_HASH;
        boolean valid = ClientSecrets.verify(expectedHash, clientSecret);

        if (subject == null || !valid) {
            log.debug("Client authentication failed");
            return Uni.createFrom().failure(new OAuth2Exception(OAuth2ErrorCode.INVALID_CLIENT));
        }

        Instant now = clock.instant();
        return resolver.activeKey(now)
                .map(key -> {
                    JWT token = tokenFactory.issue(key, subject, now);
                    return OAuth2Response.builder()
                            .accessToken(token.serialize())
                            .tokenType("Bearer")
                            .expiresIn(tokenFactory.ttl().toSeconds())
                            .build();
                });
    }

    private static boolean isInvalidClient(Throwable failure) {
        return failure instanceof OAuth2Exception exception
                && exception.getError() == OAuth2ErrorCode.INVALID_CLIENT;
    }

    static Throwable toOAuthError(Throwable failure) {
        if (failure instanceof OAuth2Exception) {
            return failure;
        }
        if (failure instanceof KeyMasterException exception
                && exception.getCode() == ErrorCode.TOO_MANY_REQUESTS) {
            return failure;
        }
        if (failure instanceof KeyMasterException exception
                && exception.getCode().getStatus() == 503) {
            return new OAuth2Exception(OAuth2ErrorCode.TEMPORARILY_UNAVAILABLE, failure);
        }
        return new OAuth2Exception(OAuth2ErrorCode.SERVER_ERROR, failure);
    }
}

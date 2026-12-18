package ru.zeker.keymaster.resource.filter;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.ext.Provider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import ru.zeker.keymaster.annotation.RequireIdentity;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.util.RoleNames;

import java.util.UUID;

/**
 * Пропускает запрос, если гейтвей передал валидный {@code X-User-Id}.
 * {@code X-User-Roles} сохраняется в контекст без проверки прав.
 */
@Slf4j
@Provider
@RequireIdentity
@RequiredArgsConstructor
public class RequireIdentityFilter implements ContainerRequestFilter {

    private final RequestContext context;

    @Override
    public void filter(ContainerRequestContext requestContext) {
        // X-User-Id уже разобран в @PreMatching RequestContextFilter.
        UUID userId = context.getUserId();

        if (userId == null) {
            log.warn("Identity denied: missing or invalid {} header, path={}",
                    Consts.HEADER_USER_ID, requestContext.getUriInfo().getRequestUri().getRawPath());
            throw new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing or invalid user identity");
        }

        context.setRoles(RoleNames.parseHeader(requestContext.getHeaderString(Consts.HEADER_USER_ROLES)));

        log.debug("Identity accepted: userId={}, path={}",
                userId, requestContext.getUriInfo().getRequestUri().getRawPath());
    }
}

package ru.zeker.keymaster.resource.filter;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.ext.Provider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.annotation.RequireIdentity;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;

import java.util.Arrays;
import java.util.List;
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

    private static final String USER_ID = "X-User-Id";
    private static final String USER_ROLES = "X-User-Roles";
    private static final String SEP = ",";

    private final RequestContext context;

    @Override
    public void filter(ContainerRequestContext requestContext) {
        String userId = requestContext.getHeaderString(USER_ID);
        UUID parsed = parseUserId(userId);

        if (parsed == null) {
            log.warn("Identity denied: missing or invalid {} header, path={}",
                    USER_ID, requestContext.getUriInfo().getRequestUri().getRawPath());
            throw new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing or invalid user identity");
        }

        context.setUserId(parsed);
        context.setRoles(parseRoles(requestContext.getHeaderString(USER_ROLES)));

        log.debug("Identity accepted: userId={}, path={}",
                parsed, requestContext.getUriInfo().getRequestUri().getRawPath());
    }

    private static UUID parseUserId(String userId) {
        if (StringUtils.isBlank(userId)) {
            return null;
        }

        try {
            return UUID.fromString(userId.trim());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static List<String> parseRoles(String rolesHeader) {
        if (StringUtils.isBlank(rolesHeader)) {
            return List.of();
        }

        return Arrays.stream(rolesHeader.split(SEP, -1))
                .map(String::trim)
                .filter(StringUtils::isNotEmpty)
                .toList();
    }
}

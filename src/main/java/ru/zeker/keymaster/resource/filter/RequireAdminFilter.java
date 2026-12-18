package ru.zeker.keymaster.resource.filter;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.ext.Provider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.annotation.RequireAdmin;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.util.RoleNames;

@Slf4j
@Provider
@RequireAdmin
@RequiredArgsConstructor
public class RequireAdminFilter implements ContainerRequestFilter {

    @Override
    public void filter(ContainerRequestContext requestContext) {
        String userId = requestContext.getHeaderString(Consts.HEADER_USER_ID);
        String rolesHeader = requestContext.getHeaderString(Consts.HEADER_USER_ROLES);
        String path = requestContext.getUriInfo().getRequestUri().getRawPath();

        if (StringUtils.isBlank(userId)) {
            log.warn("Admin access denied: missing {} header, path={}", Consts.HEADER_USER_ID, path);
            throw new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing or invalid user identity");
        }

        if (StringUtils.isBlank(rolesHeader)) {
            log.warn("Admin access denied: missing {} header, userId={}, path={}",
                    Consts.HEADER_USER_ROLES, userId, path);
            throw new KeyMasterException(ErrorCode.UNAUTHORIZED, "Missing user roles");
        }

        if (!RoleNames.parseHeader(rolesHeader).contains(Role.ADMIN_ROLE)) {
            log.warn("Admin access denied: user has no admin role, userId={}, path={}", userId, path);
            throw new KeyMasterException(ErrorCode.FORBIDDEN, "Admin role required");
        }

        log.debug("Admin access granted: userId={}, path={}", userId, path);
    }
}

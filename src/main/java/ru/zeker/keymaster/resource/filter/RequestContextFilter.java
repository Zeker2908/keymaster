package ru.zeker.keymaster.resource.filter;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.container.PreMatching;
import jakarta.ws.rs.ext.Provider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.MDC;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.context.RequestContext;

import java.util.UUID;
import java.util.regex.Pattern;

@Slf4j
@Provider
@PreMatching
@RequiredArgsConstructor
public class RequestContextFilter implements ContainerRequestFilter, ContainerResponseFilter {

    private static final String MDC_KEY_REQUEST_ID = "requestId";
    private static final String MDC_KEY_USER_ID = "userId";

    private static final String REQUEST_START_TIME = "requestStartTime";

    private static final Pattern VALID_REQUEST_ID = Pattern.compile("[a-zA-Z0-9._-]{1,128}");

    private final RequestContext requestContext;

    @Override
    public void filter(ContainerRequestContext request) {
        long startTime = System.nanoTime();
        request.setProperty(REQUEST_START_TIME, startTime);

        String requestId = request.getHeaderString(Consts.HEADER_REQUEST_ID);

        if (requestId == null || !VALID_REQUEST_ID.matcher(requestId).matches()) {
            requestId = UUID.randomUUID().toString();
        }

        requestContext.setRequestId(requestId);
        MDC.put(MDC_KEY_REQUEST_ID, requestId);
        request.setProperty(Consts.HEADER_REQUEST_ID, requestId);

        String userId = request.getHeaderString(Consts.HEADER_USER_ID);

        if (userId != null) {
            try {
                UUID parsed = UUID.fromString(userId.trim());
                requestContext.setUserId(parsed);
                MDC.put(MDC_KEY_USER_ID, parsed.toString());
            } catch (IllegalArgumentException e) {
                requestContext.setUserId(null);
                MDC.remove(MDC_KEY_USER_ID);
            }
        }

        String clientIp = extractClientIp(request.getHeaderString(Consts.HEADER_FORWARDED_FOR));

        requestContext.setClientIp(clientIp);

        log.debug("HTTP request started: method={} path={}",
                request.getMethod(),
                request.getUriInfo().getRequestUri().getRawPath());
    }

    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        String requestId = (String) request.getProperty(Consts.HEADER_REQUEST_ID);

        if (requestId != null) {
            response.getHeaders().putSingle(Consts.HEADER_REQUEST_ID, requestId);
        }

        long startTime = (long) request.getProperty(REQUEST_START_TIME);
        long duration = (System.nanoTime() - startTime) / 1_000_000;

        log.info("HTTP request finished: method={} path={} status={} duration={}ms",
                request.getMethod(),
                request.getUriInfo().getRequestUri().getRawPath(),
                response.getStatus(),
                duration);

        MDC.remove(MDC_KEY_REQUEST_ID);
        MDC.remove(MDC_KEY_USER_ID);
    }

    private String extractClientIp(String forwardedFor) {
        if (StringUtils.isBlank(forwardedFor)) {
            return null;
        }

        int comma = forwardedFor.indexOf(',');
        String clientIp = (comma >= 0 ? forwardedFor.substring(0, comma) : forwardedFor).trim();

        if (clientIp.isBlank() || "unknown".equalsIgnoreCase(clientIp)) {
            return null;
        }

        return clientIp;
    }
}

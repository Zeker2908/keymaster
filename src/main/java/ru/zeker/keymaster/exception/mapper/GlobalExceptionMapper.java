package ru.zeker.keymaster.exception.mapper;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.ConstraintViolationException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jboss.resteasy.reactive.server.ServerExceptionMapper;
import ru.zeker.keymaster.exception.ErrorResponseFactory;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.OAuth2ErrorCode;
import ru.zeker.keymaster.exception.OAuth2ErrorResponseFactory;
import ru.zeker.keymaster.exception.OAuth2Exception;
import ru.zeker.keymaster.exception.dto.ErrorDetail;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.util.RetryAfter;

import java.util.List;

@Slf4j
@ApplicationScoped
@RequiredArgsConstructor
public class GlobalExceptionMapper {

    private static final String RETRY_AFTER = "Retry-After";

    private final ErrorResponseFactory errorResponseFactory;
    private final OAuth2ErrorResponseFactory oauth2ErrorResponseFactory;

    @ServerExceptionMapper
    public Response handleKeyMaster(KeyMasterException exception, UriInfo uriInfo) {
        if (exception.getCode().getStatus() >= 500) {
            log.error("Keymaster exception for request: {} - {}", path(uriInfo), exception.getMessage());
        } else {
            log.debug("Keymaster exception for request: {} - {}", path(uriInfo), exception.getMessage());
        }

        Response response = errorResponseFactory.create(
                exception.getCode().getStatus(),
                exception.getCode().name(),
                exception.getMessage(),
                exception.getDetails(),
                uriInfo
        );

        if (exception.getRetryAfter() == null) {
            return response;
        }

        return Response.fromResponse(response)
                .header(RETRY_AFTER, Long.toString(RetryAfter.seconds(exception.getRetryAfter())))
                .build();
    }

    @ServerExceptionMapper
    public Response handleValidation(ConstraintViolationException exception, UriInfo uriInfo) {
        List<ErrorDetail> details = exception.getConstraintViolations().stream()
                .map(v -> new ErrorDetail(v.getPropertyPath().toString(), v.getMessage()))
                .toList();

        log.warn("Validation failed for request: {} ({} violations)", path(uriInfo), details.size());

        return errorResponseFactory.create(
                Response.Status.BAD_REQUEST,
                "Validation failed",
                details,
                uriInfo
        );
    }

    @ServerExceptionMapper
    public Response handleWebApplication(WebApplicationException exception, UriInfo uriInfo) {
        Response originalResponse = exception.getResponse();
        int statusCode = originalResponse.getStatus();
        String path = path(uriInfo);

        if (statusCode >= 400 && statusCode < 500 && path.endsWith("/auth/token")) {
            OAuth2ErrorCode code = statusCode == 401
                    ? OAuth2ErrorCode.INVALID_CLIENT
                    : OAuth2ErrorCode.INVALID_REQUEST;
            return oauth2ErrorResponseFactory.create(code, code.getDefaultDescription());
        }

        if (statusCode >= 500) {
            log.error("HTTP {} while processing request: {}", statusCode, path, exception);
        } else {
            log.warn("HTTP {} while processing request: {}", statusCode, path);
        }

        String reason = statusReason(Response.Status.fromStatusCode(statusCode));
        ErrorResponse body = errorResponseFactory.createBody(
                statusCode,
                reason,
                reason,
                List.of(),
                uriInfo
        );

        return Response.fromResponse(originalResponse)
                .type(MediaType.APPLICATION_JSON_TYPE)
                .entity(body)
                .build();
    }

    @ServerExceptionMapper
    public Response handleUnexpected(Throwable throwable, UriInfo uriInfo) {
        log.error("Unhandled exception while processing request: {}", path(uriInfo), throwable);

        return errorResponseFactory.create(
                Response.Status.INTERNAL_SERVER_ERROR,
                "Internal server error",
                uriInfo
        );
    }

    @ServerExceptionMapper
    public Response handleOauthException(OAuth2Exception exception, UriInfo uriInfo) {
        OAuth2ErrorCode code = exception.getError();
        int status = code.getStatus();
        boolean serverSide = status >= 500;

        if (serverSide) {
            log.error("OAuth2 exception for request: {} - {}", path(uriInfo), exception.getMessage(), exception);
        } else {
            log.debug("OAuth2 exception for request: {} - {}", path(uriInfo), exception.getMessage());
        }

        String description = serverSide ? code.getDefaultDescription() : exception.getMessage();

        return oauth2ErrorResponseFactory.create(code, description);
    }

    private String path(UriInfo uriInfo) {
        return uriInfo.getRequestUri().getRawPath();
    }

    private static String statusReason(Response.Status status) {
        return status != null ? status.getReasonPhrase() : "HTTP Error";
    }
}

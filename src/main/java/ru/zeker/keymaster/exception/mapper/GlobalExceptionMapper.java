package ru.zeker.keymaster.exception.mapper;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.ConstraintViolationException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriInfo;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jboss.resteasy.reactive.server.ServerExceptionMapper;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.exception.ErrorResponseFactory;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.OAuth2ErrorCode;
import ru.zeker.keymaster.exception.OAuth2ErrorResponseFactory;
import ru.zeker.keymaster.exception.OAuth2Exception;
import ru.zeker.keymaster.exception.dto.ErrorDetail;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.exception.dto.OAuth2ErrorResponse;

import java.time.Duration;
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
                .header(RETRY_AFTER, retryAfterSeconds(exception.getRetryAfter()))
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
        Response.Status status = Response.Status.fromStatusCode(statusCode);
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

        ErrorResponse body = errorResponseFactory.createBody(
                statusCode,
                status != null ? status.getReasonPhrase() : "HTTP Error",
                status != null ? status.getReasonPhrase() : "Request failed",
                List.of(),
                uriInfo
        );

        return Response.fromResponse(originalResponse)
                .type(MediaType.APPLICATION_JSON_TYPE)
                .entity(body)
                .header("Content-Length", null)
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

        Response.ResponseBuilder builder = Response.status(status)
                .type(MediaType.APPLICATION_JSON_TYPE)
                .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                .header("Pragma", "no-cache");

        if (code == OAuth2ErrorCode.INVALID_CLIENT) {
            builder.header(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"keymaster\", charset=\"UTF-8\"");
        }
        if (code == OAuth2ErrorCode.TEMPORARILY_UNAVAILABLE) {
            builder.header(HttpHeaders.RETRY_AFTER, "30");
        }

        return builder.entity(new OAuth2ErrorResponse(code.getWireCode(), description, null)).build();
    }

    private String path(UriInfo uriInfo) {
        return uriInfo.getRequestUri().getRawPath();
    }

    private static String retryAfterSeconds(Duration retryAfter) {
        long seconds = Math.max(1, (retryAfter.toMillis() + 999) / 1000);
        return Long.toString(seconds);
    }
}

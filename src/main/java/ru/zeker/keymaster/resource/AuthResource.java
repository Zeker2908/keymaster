package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.dto.request.RefreshRequest;
import ru.zeker.keymaster.dto.request.ResetPasswordRequest;
import ru.zeker.keymaster.dto.response.WebTokenResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.AuthService;
import ru.zeker.keymaster.service.CookieService;
import ru.zeker.keymaster.service.PrincipalService;

import java.util.Optional;

@Path("/v1/auth")
@ApplicationScoped
@Produces(MediaType.APPLICATION_JSON)
@RequiredArgsConstructor
public class AuthResource {

    private final AuthService auth;
    private final CookieService cookies;
    private final PrincipalService principals;
    private final RequestContext context;

    @POST
    @Path("/login")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> login(@Valid LoginRequest request) {
        return auth.login(context.actor(), request)
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/login")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> loginWeb(@Valid LoginRequest request) {
        return auth.login(context.actor(), request)
                .map(tokenResponse -> Response.ok(WebTokenResponse.of(tokenResponse))
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.refreshToken(tokenResponse.refreshToken()))
                        .build());
    }

    @POST
    @Path("/token")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Uni<Response> loginBySecret(
            @HeaderParam(HttpHeaders.AUTHORIZATION) String authorization,
            @FormParam("grant_type") String grantType,
            @FormParam("client_id") String bodyClientId,
            @FormParam("client_secret") String bodyClientSecret,
            @FormParam("scope") String scope
    ) {
        //TODO:
        return null;
    }

    @POST
    @Path("/refresh")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> refresh(RefreshRequest request) {
        return auth.refresh(request.refreshToken())
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/refresh")
    public Uni<Response> refreshWeb(@Context HttpHeaders headers) {
        return cookies.refreshToken(headers)
                .map(auth::refresh)
                .orElseGet(() -> Uni.createFrom().failure(
                        new KeyMasterException(ErrorCode.INVALID_REFRESH_TOKEN)))
                .map(tokenResponse -> Response.ok(WebTokenResponse.of(tokenResponse))
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.refreshToken(tokenResponse.refreshToken()))
                        .build());
    }

    @POST
    @Path("/logout")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> logout(RefreshRequest request) {
        return Optional.ofNullable(request)
                .map(RefreshRequest::refreshToken)
                .filter(StringUtils::isNotBlank)
                .map(auth::logout)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/logout")
    public Uni<Response> logout(@Context HttpHeaders headers) {
        return cookies.refreshToken(headers)
                .map(auth::logout)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.clearRefreshToken())
                        .build());
    }

    @POST
    @Path("/logout/all")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> logoutAll(RefreshRequest request) {
        return Optional.ofNullable(request)
                .map(RefreshRequest::refreshToken)
                .filter(StringUtils::isNotBlank)
                .map(auth::logoutAll)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/logout/all")
    public Uni<Response> logoutAll(@Context HttpHeaders headers) {
        return cookies.refreshToken(headers)
                .map(auth::logoutAll)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.clearRefreshToken())
                        .build());
    }

    @POST
    @Path("/password")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> resetPassword(@Valid ResetPasswordRequest request) {
        return principals.resetPassword(context.actor(), request)
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

}

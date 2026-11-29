package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import lombok.RequiredArgsConstructor;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.dto.request.RefreshRequest;
import ru.zeker.keymaster.dto.response.WebTokenResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.service.AuthService;
import ru.zeker.keymaster.service.CookieService;

@Path("/v1/auth")
@ApplicationScoped
@Produces(MediaType.APPLICATION_JSON)
@RequiredArgsConstructor
public class AuthResource {

    private final AuthService sessions;
    private final CookieService cookies;
    private final RequestContext context;

    @POST
    @Path("/login")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> login(@Valid LoginRequest request) {
        return sessions.login(context.actor(), request)
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_CACHE)
                        .build());
    }

    @POST
    @Path("/web/login")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> loginWeb(@Valid LoginRequest request) {
        return sessions.login(context.actor(), request)
                .map(tokenResponse -> Response.ok(WebTokenResponse.of(tokenResponse))
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_CACHE)
                        .cookie(cookies.refreshToken(tokenResponse.refreshToken()))
                        .build());
    }

    @POST
    @Path("/refresh")
    @Consumes(MediaType.APPLICATION_JSON)
    public Uni<Response> refresh(@Valid RefreshRequest request) {
        return sessions.refresh(request)
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_CACHE)
                        .build());
    }

    @POST
    @Path("/web/refresh")
    public Uni<Response> refreshWeb(@Context HttpHeaders headers) {
        return cookies.refreshToken(headers)
                .map(refreshToken -> sessions.refresh(new RefreshRequest(refreshToken)))
                .orElseGet(() -> Uni.createFrom().failure(
                        new KeyMasterException(ErrorCode.INVALID_REFRESH_TOKEN)))
                .map(tokenResponse -> Response.ok(WebTokenResponse.of(tokenResponse))
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_CACHE)
                        .cookie(cookies.refreshToken(tokenResponse.refreshToken()))
                        .build());
    }
}

package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import lombok.RequiredArgsConstructor;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.service.AuthService;

@Path("/v1/auth")
@ApplicationScoped
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
@RequiredArgsConstructor
public class AuthResource {

    private final AuthService sessions;
    private final RequestContext context;

    @POST
    @Path("/login")
    public Uni<Response> login(@Valid LoginRequest request) {
        return sessions.login(context.actor(), request)
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, "no-cache")
                        .build());
    }
}


package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import lombok.RequiredArgsConstructor;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.eclipse.microprofile.openapi.annotations.media.Content;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import org.eclipse.microprofile.openapi.annotations.responses.APIResponse;
import org.eclipse.microprofile.openapi.annotations.tags.Tag;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.service.jwk.JwksBuilder;

import java.util.Map;

@Path("/v1/jwks")
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "JWKS", description = "Публичные ключи подписи для гейтвея")
public class JwksResource {

    private final JwksBuilder jwksBuilder;

    @GET
    @Operation(
            summary = "JWKS",
            description = "Возвращает публичные ключи подписи в формате JWKS."
    )
    @APIResponse(
            responseCode = "200",
            description = "Набор публичных ключей",
            content = @Content(
                    mediaType = MediaType.APPLICATION_JSON,
                    schema = @Schema(implementation = Map.class)
            )
    )
    public Uni<Response> jwks() {
        return jwksBuilder.getJwks()
                .map(jwks -> Response.ok(jwks.toJSONObject())
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }
}


package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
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
import ru.zeker.keymaster.dto.response.RulesDocument;
import ru.zeker.keymaster.service.RuleService;

@Path("/v1/rules")
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "Rules", description = "Набор RBAC-правил для гейтвея")
public class RulesResource {

    private static final String ETAG_FORMAT = "\"%d\"";

    private final RuleService rules;

    @GET
    @Operation(
            summary = "Правила доступа",
            description = "Возвращает согласованный снимок правил в формате гейтвея."
    )
    @APIResponse(
            responseCode = "200",
            description = "Текущий набор правил",
            content = @Content(
                    mediaType = MediaType.APPLICATION_JSON,
                    schema = @Schema(implementation = RulesDocument.class)
            )
    )
    @APIResponse(
            responseCode = "503",
            description = "Сохранённый набор правил невалиден"
    )
    public Uni<Response> rules(
            @HeaderParam(HttpHeaders.IF_NONE_MATCH) String ifNoneMatch
    ) {
        return rules.snapshot()
                .map(snapshot -> {
                    String etag = ETAG_FORMAT.formatted(snapshot.version());

                    Response.ResponseBuilder response = etag.equals(ifNoneMatch)
                            ? Response.notModified()
                            : Response.ok(snapshot.document());

                    return response
                            .header(HttpHeaders.ETAG, etag)
                            .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                            .build();
                });
    }
}

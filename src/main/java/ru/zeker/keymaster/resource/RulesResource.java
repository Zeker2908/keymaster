
package ru.zeker.keymaster.resource;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import org.eclipse.microprofile.openapi.annotations.enums.SchemaType;
import org.eclipse.microprofile.openapi.annotations.headers.Header;
import org.eclipse.microprofile.openapi.annotations.media.Content;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import org.eclipse.microprofile.openapi.annotations.parameters.Parameter;
import org.eclipse.microprofile.openapi.annotations.responses.APIResponse;
import org.eclipse.microprofile.openapi.annotations.tags.Tag;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.dto.response.RulesDocument;
import ru.zeker.keymaster.service.RuleService;
import ru.zeker.keymaster.util.EntityTag;

@Path("/v1/rules")
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "Rules", description = "Набор RBAC-правил для гейтвея")
public class RulesResource {

    private static final String RULES_VERSION_HEADER = "X-Rules-Version";

    private final RuleService rules;
    private final ObjectMapper json;

    @GET
    @Operation(
            summary = "Правила доступа",
            description = """
                    Возвращает согласованный снимок правил в формате гейтвея.
                    Поддерживает условный GET: если документ не изменился с прошлого
                    запроса, отвечает 304 без тела. ETag считается от содержимого,
                    поэтому меняется при любом изменении набора правил, в том числе
                    внесённом миграцией или правкой в БД."""
    )
    @APIResponse(
            responseCode = "200",
            description = "Текущий набор правил",
            headers = @Header(
                    name = HttpHeaders.ETAG,
                    description = "Сильный валидатор содержимого: присылайте его в If-None-Match",
                    schema = @Schema(type = SchemaType.STRING)
            ),
            content = @Content(
                    mediaType = MediaType.APPLICATION_JSON,
                    schema = @Schema(implementation = RulesDocument.class)
            )
    )
    @APIResponse(
            responseCode = "304",
            description = "Документ не изменился с прошлого запроса"
    )
    @APIResponse(
            responseCode = "503",
            description = "Сохранённый набор правил невалиден"
    )
    public Uni<Response> rules(
            @Parameter(
                    description = "ETag из предыдущего ответа",
                    example = "\"5f2c8a11b3d94c6ee7a0d1f2c3b4a5d6\"",
                    schema = @Schema(type = SchemaType.STRING)
            )
            @HeaderParam(HttpHeaders.IF_NONE_MATCH) String ifNoneMatch
    ) {
        return rules.snapshot()
                .map(snapshot -> {
                    byte[] document = serialize(snapshot.document());
                    String etag = EntityTag.of(document);

                    Response.ResponseBuilder response = EntityTag.matches(etag, ifNoneMatch)
                            ? Response.notModified()
                            : Response.ok(document).type(MediaType.APPLICATION_JSON);

                    return response
                            .header(HttpHeaders.ETAG, etag)
                            .header(HttpHeaders.CACHE_CONTROL, Consts.REVALIDATE)
                            .header(RULES_VERSION_HEADER, snapshot.version())
                            .build();
                });
    }

    private byte[] serialize(RulesDocument document) {
        try {
            return json.writeValueAsBytes(document);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize the rules document", e);
        }
    }
}

package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.validation.constraints.Pattern;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import lombok.RequiredArgsConstructor;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.eclipse.microprofile.openapi.annotations.media.Content;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import org.eclipse.microprofile.openapi.annotations.responses.APIResponse;
import org.eclipse.microprofile.openapi.annotations.security.SecurityRequirement;
import org.eclipse.microprofile.openapi.annotations.security.SecurityRequirementsSet;
import org.eclipse.microprofile.openapi.annotations.tags.Tag;
import ru.zeker.keymaster.annotation.RequireAdmin;
import ru.zeker.keymaster.domain.Patterns;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.dto.request.NewSigningKeyRequest;
import ru.zeker.keymaster.dto.request.RevokeSigningKeyRequest;
import ru.zeker.keymaster.dto.response.SigningKeyResponse;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.service.key.SigningKeyService;

import java.util.List;

@Path("/v1/admin")
@RequireAdmin
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "Admin keys", description = "Управление signing-ключами и ротацией")
@SecurityRequirementsSet({
        @SecurityRequirement(name = "X-User-Id"),
        @SecurityRequirement(name = "X-User-Roles")
})
@APIResponse(
        responseCode = "401",
        description = "Заголовки гейтвея отсутствуют или некорректны",
        content = @Content(schema = @Schema(implementation = ErrorResponse.class))
)
@APIResponse(
        responseCode = "403",
        description = "У пользователя нет роли admin",
        content = @Content(schema = @Schema(implementation = ErrorResponse.class))
)
public class AdminKeyResource {

    private final SigningKeyService keys;
    private final RequestContext context;

    @GET
    @Path("/keys")
    @Operation(
            summary = "Список signing-ключей",
            description = "Возвращает метаданные всех signing-ключей и вычисленное состояние без ключевого материала."
    )
    @APIResponse(
            responseCode = "200",
            description = "Список signing-ключей",
            content = @Content(schema = @Schema(implementation = SigningKeyResponse.class))
    )
    public Uni<List<SigningKeyResponse>> list() {
        return keys.list()
                .map(views -> views.stream().map(SigningKeyResponse::from).toList());
    }

    @POST
    @Path("/keys")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Создать преемника signing-ключа",
            description = "Создаёт запланированного преемника текущего активного ключа. "
                    + "Если преемник уже есть, возвращает 409."
    )
    @APIResponse(
            responseCode = "201",
            description = "Преемник создан",
            content = @Content(schema = @Schema(implementation = SigningKeyResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Недопустимый алгоритм или некорректное расписание",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Преемник уже существует",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> createSuccessor(@Valid NewSigningKeyRequest request) {
        NewSigningKeyRequest resolved = request == null ? new NewSigningKeyRequest(null, null) : request;

        return keys.scheduleSuccessor(context.actor(), resolved.algorithm(), resolved.activateAt())
                .map(key -> Response.status(Response.Status.CREATED)
                        .entity(SigningKeyResponse.from(key))
                        .build());
    }

    @POST
    @Path("/keys/{kid}/revoke")
    @Operation(
            summary = "Отозвать signing-ключ",
            description = "Отзывает ключ по ADR-025. Активный ключ с готовым преемником "
                    + "промоутит преемника; force создаёт новый ключ с немедленной активацией."
    )
    @APIResponse(responseCode = "204", description = "Ключ отозван")
    @APIResponse(
            responseCode = "404",
            description = "Ключ не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Нет готового преемника для активного ключа",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> revoke(
            @PathParam("kid")
            @Pattern(regexp = Patterns.SIGNING_KEY_ID, message = "must be a valid signing key id")
            String kid,
            @Valid RevokeSigningKeyRequest request) {
        boolean force = request != null && request.isForce();

        return keys.revoke(context.actor(), kid, force)
                .replaceWith(Response.noContent().build());
    }
}

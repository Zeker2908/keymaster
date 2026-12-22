package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.constraints.Pattern;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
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
import ru.zeker.keymaster.dto.response.RoleResponse;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.service.DelegationService;

import java.util.List;

@Path("/v1/admin")
@RequireAdmin
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "Admin delegations", description = "Управление делегациями ролей")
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
public class AdminDelegationResource {

    private final DelegationService delegations;
    private final RequestContext context;

    @GET
    @Path("/roles/{manager}/delegations")
    @Operation(
            summary = "Назначаемые роли",
            description = "Возвращает роли, которые управляющая роль вправе назначать."
    )
    @APIResponse(responseCode = "200", description = "Список назначаемых ролей")
    @APIResponse(
            responseCode = "404",
            description = "Роль не найдена",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Системная роль не может участвовать в делегациях",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<List<RoleResponse>> list(
            @PathParam("manager")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String manager) {
        return delegations.list(manager);
    }

    @PUT
    @Path("/roles/{manager}/delegations/{assignable}")
    @Operation(
            summary = "Добавить делегацию",
            description = "Идемпотентно разрешает управляющей роли назначать указанную роль."
    )
    @APIResponse(responseCode = "204", description = "Делегация добавлена или уже существует")
    @APIResponse(
            responseCode = "404",
            description = "Управляющая или назначаемая роль не найдена",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Системная роль, цепочка делегаций или небезопасная роль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> add(
            @PathParam("manager")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String manager,
            @PathParam("assignable")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String assignable) {
        return delegations.add(context.actor(), manager, assignable)
                .replaceWith(Response.noContent().build());
    }

    @DELETE
    @Path("/roles/{manager}/delegations/{assignable}")
    @Operation(
            summary = "Удалить делегацию",
            description = "Идемпотентно запрещает управляющей роли назначать указанную роль."
    )
    @APIResponse(responseCode = "204", description = "Делегация удалена или уже отсутствует")
    @APIResponse(
            responseCode = "404",
            description = "Управляющая или назначаемая роль не найдена",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Системная роль не может участвовать в делегациях",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> remove(
            @PathParam("manager")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String manager,
            @PathParam("assignable")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String assignable) {
        return delegations.remove(context.actor(), manager, assignable)
                .replaceWith(Response.noContent().build());
    }
}

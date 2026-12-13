package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Pattern;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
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
import ru.zeker.keymaster.dto.request.NewRoleRequest;
import ru.zeker.keymaster.dto.request.NewUserRequest;
import ru.zeker.keymaster.dto.request.ResetPasswordRequest;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.dto.response.RoleDetailsResponse;
import ru.zeker.keymaster.dto.response.UserResponse;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.service.PrincipalService;
import ru.zeker.keymaster.service.RoleService;

import java.util.UUID;

@Path("/v1/admin")
@RequireAdmin
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "Admin", description = "Административное управление пользователями и ролями")
@SecurityRequirementsSet({
        @SecurityRequirement(name = "X-User-Id"),
        @SecurityRequirement(name = "X-User-Roles")
})
@APIResponse(responseCode = "401", description = "Заголовки гейтвея отсутствуют или некорректны",
        content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
@APIResponse(responseCode = "403", description = "У пользователя нет роли admin",
        content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
public class AdminResource {

    private final PrincipalService principals;
    private final RoleService roles;
    private final RequestContext context;

    @POST
    @Path("/users")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(summary = "Создать пользователя",
            description = "Создаёт пользователя, сохраняет пароль и назначает роли. "
                    + "Роль account назначается автоматически.")
    @APIResponse(responseCode = "201", description = "Пользователь создан",
            content = @Content(schema = @Schema(implementation = UserResponse.class)))
    @APIResponse(responseCode = "400", description = "Некорректные данные или слабый пароль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    @APIResponse(responseCode = "409", description = "Пользователь с таким логином уже существует",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    public Uni<Response> createUser(@Valid NewUserRequest request) {
        return principals.create(context.actor(), request)
                .map(user -> Response.created(
                                UriBuilder.fromPath("/v1/admin/users/{id}").build(user.id()))
                        .entity(user)
                        .build());
    }

    @GET
    @Path("/users")
    @Operation(summary = "Список пользователей", description = "Возвращает пользователей с постраничной разбивкой.")
    @APIResponse(responseCode = "200", description = "Страница пользователей",
            content = @Content(schema = @Schema(implementation = PageResponse.class)))
    public Uni<PageResponse<UserResponse>> getUsers(
            @QueryParam("page") @Min(0) int page,
            @QueryParam("size") @DefaultValue("20") @Min(1) @Max(200) int size) {
        return principals.getAllPageable(page, size);
    }

    @GET
    @Path("/users/{id}")
    @Operation(summary = "Получить пользователя", description = "Возвращает пользователя и его роли.")
    @APIResponse(responseCode = "200", description = "Пользователь найден",
            content = @Content(schema = @Schema(implementation = UserResponse.class)))
    @APIResponse(responseCode = "404", description = "Пользователь не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    public Uni<UserResponse> getUser(
            @PathParam("id")
            @Pattern(regexp = Patterns.UUID, message = "must be a valid UUID")
            String id) {
        return principals.getById(UUID.fromString(id));
    }

    @PUT
    @Path("/users/{id}/roles/{role}")
    @Operation(summary = "Назначить роль", description = "Идемпотентно назначает роль пользователю.")
    @APIResponse(responseCode = "204", description = "Роль назначена")
    @APIResponse(responseCode = "404", description = "Пользователь или роль не найдены",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    public Uni<Response> assignRole(
            @PathParam("id")
            @Pattern(regexp = Patterns.UUID, message = "must be a valid UUID")
            String id,
            @PathParam("role")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String role) {
        return principals.assignRole(context.actor(), UUID.fromString(id), role)
                .replaceWith(Response.noContent().build());
    }

    @DELETE
    @Path("/users/{id}/roles/{role}")
    @Operation(summary = "Снять роль",
            description = "Снимает роль с пользователя. Роль account снять нельзя, "
                    + "последнюю роль admin — тоже.")
    @APIResponse(responseCode = "204", description = "Роль снята")
    @APIResponse(responseCode = "409", description = "Роль не может быть снята",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    public Uni<Response> revokeRole(
            @PathParam("id")
            @Pattern(regexp = Patterns.UUID, message = "must be a valid UUID")
            String id,
            @PathParam("role")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String role) {
        return principals.revokeRole(context.actor(), UUID.fromString(id), role)
                .replaceWith(Response.noContent().build());
    }

    @POST
    @Path("/users/{id}/disable")
    @Operation(summary = "Заблокировать пользователя",
            description = "Переводит пользователя в DISABLED и отзывает все его refresh-сессии.")
    @APIResponse(responseCode = "204", description = "Пользователь заблокирован")
    @APIResponse(responseCode = "409", description = "Нельзя заблокировать последнего активного admin",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    public Uni<Response> disableUser(
            @PathParam("id")
            @Pattern(regexp = Patterns.UUID, message = "must be a valid UUID")
            String id) {
        return principals.disable(context.actor(), UUID.fromString(id))
                .replaceWith(Response.noContent().build());
    }

    @POST
    @Path("/users/{id}/enable")
    @Operation(summary = "Разблокировать пользователя",
            description = "Переводит пользователя в ACTIVE.")
    @APIResponse(responseCode = "204", description = "Пользователь разблокирован")
    public Uni<Response> enableUser(
            @PathParam("id")
            @Pattern(regexp = Patterns.UUID, message = "must be a valid UUID")
            String id) {
        return principals.enable(context.actor(), UUID.fromString(id))
                .replaceWith(Response.noContent().build());
    }

    @PUT
    @Path("/users/{id}/password")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(summary = "Сбросить пароль пользователя",
            description = "Меняет пароль пользователя и отзывает все его refresh-сессии.")
    @APIResponse(responseCode = "204", description = "Пароль изменён")
    @APIResponse(responseCode = "404", description = "Пользователь не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    public Uni<Response> resetPassword(@PathParam("id")
                                       @Pattern(regexp = Patterns.UUID, message = "must be a valid UUID")
                                       String id,
                                       @Valid ResetPasswordRequest request) {
        return principals.adminResetPassword(context.actor(), UUID.fromString(id), request)
                .replaceWith(Response.noContent().build());
    }

    @POST
    @Path("/roles")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(summary = "Создать роль", description = "Создаёт новую роль проекта.")
    @APIResponse(responseCode = "201", description = "Роль создана",
            content = @Content(schema = @Schema(implementation = RoleDetailsResponse.class)))
    @APIResponse(responseCode = "409", description = "Роль с таким именем уже существует",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class)))
    public Uni<Response> addRole(@Valid NewRoleRequest request) {
        return roles.create(context.actor(), request)
                .map(response -> Response.status(Response.Status.CREATED).entity(response).build());
    }
}


package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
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
import jakarta.ws.rs.core.HttpHeaders;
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
import ru.zeker.keymaster.annotation.RequireIdentity;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.Patterns;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.dto.request.NewClientRequest;
import ru.zeker.keymaster.dto.request.NewRoleRequest;
import ru.zeker.keymaster.dto.request.NewUserRequest;
import ru.zeker.keymaster.dto.request.ResetPasswordRequest;
import ru.zeker.keymaster.dto.response.ClientResponse;
import ru.zeker.keymaster.dto.response.ClientSecretResponse;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.dto.response.PrincipalResponse;
import ru.zeker.keymaster.dto.response.RoleDetailsResponse;
import ru.zeker.keymaster.dto.response.UserResponse;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.service.ClientService;
import ru.zeker.keymaster.service.PrincipalService;
import ru.zeker.keymaster.service.RoleService;

import java.util.UUID;

@Path("/v1/admin")
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "Admin", description = "Административное управление пользователями, API-клиентами и ролями")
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
public class AdminResource {

    private final PrincipalService principals;
    private final ClientService clients;
    private final RoleService roles;
    private final RequestContext context;

    @POST
    @Path("/users")
    @RequireIdentity
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Создать пользователя",
            description = "Создаёт пользователя, сохраняет пароль и назначает роли. "
                    + "Роль account назначается автоматически. Админ может назначать любые роли, "
                    + "клиент с делегациями — только назначенные ему роли."
    )
    @APIResponse(
            responseCode = "201",
            description = "Пользователь создан",
            content = @Content(schema = @Schema(implementation = UserResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректные данные или слабый пароль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Пользователь с таким логином уже существует",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> createUser(@NotNull @Valid NewUserRequest request) {
        return principals.create(context.actor(), context.getRoles(), request)
                .map(user -> Response.created(
                                UriBuilder.fromPath("/v1/admin/principals/{id}").build(user.id()))
                        .entity(user)
                        .build());
    }

    @GET
    @Path("/principals")
    @RequireAdmin
    @Operation(
            summary = "Список принципалов",
            description = "Возвращает пользователей и API-клиентов с постраничной разбивкой."
    )
    @APIResponse(
            responseCode = "200",
            description = "Страница принципалов",
            content = @Content(schema = @Schema(implementation = PageResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректные параметры пагинации",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<PageResponse<PrincipalResponse>> getPrincipals(
            @QueryParam("page") @DefaultValue("0") @Min(0) int page,
            @QueryParam("size") @DefaultValue("20") @Min(1) @Max(200) int size) {
        return principals.getAllPrincipalsPageable(page, size);
    }

    @GET
    @Path("/principals/{id}")
    @RequireAdmin
    @Operation(
            summary = "Получить принципала",
            description = "Возвращает пользователя или API-клиента и его роли."
    )
    @APIResponse(
            responseCode = "200",
            description = "Принципал найден",
            content = @Content(schema = @Schema(implementation = PrincipalResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректный UUID",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Принципал не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<PrincipalResponse> getPrincipal(@PathParam("id") UUID id) {
        return principals.getPrincipalById(id);
    }

    @PUT
    @Path("/principals/{id}/roles/{role}")
    @RequireAdmin
    @Operation(
            summary = "Назначить роль принципалу",
            description = "Идемпотентно назначает роль пользователю или API-клиенту. "
                    + "API-клиенту нельзя назначить роли admin и account."
    )
    @APIResponse(responseCode = "204", description = "Роль назначена")
    @APIResponse(
            responseCode = "400",
            description = "Некорректный UUID или имя роли, роль запрещена для API-клиента",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Принципал или роль не найдены",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> assignRole(
            @PathParam("id") UUID id,
            @PathParam("role")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String role) {
        return principals.assignRole(context.actor(), id, role)
                .replaceWith(Response.noContent().build());
    }

    @DELETE
    @Path("/principals/{id}/roles/{role}")
    @RequireAdmin
    @Operation(
            summary = "Снять роль",
            description = "Снимает роль с пользователя или API-клиента. Роль account снять нельзя, "
                    + "последнюю роль admin — тоже."
    )
    @APIResponse(responseCode = "204", description = "Роль снята")
    @APIResponse(
            responseCode = "400",
            description = "Некорректный UUID или имя роли",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Принципал или роль не найдены",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Роль не может быть снята",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> revokeRole(
            @PathParam("id") UUID id,
            @PathParam("role")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String role) {
        return principals.revokeRole(context.actor(), id, role)
                .replaceWith(Response.noContent().build());
    }

    @POST
    @Path("/principals/{id}/disable")
    @RequireAdmin
    @Operation(
            summary = "Заблокировать принципала",
            description = "Переводит пользователя или API-клиента в DISABLED "
                    + "и отзывает refresh-сессии пользователя."
    )
    @APIResponse(responseCode = "204", description = "Принципал заблокирован")
    @APIResponse(
            responseCode = "400",
            description = "Некорректный UUID",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Принципал не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Нельзя заблокировать последнего активного admin",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> disablePrincipal(@PathParam("id") UUID id) {
        return principals.disable(context.actor(), id)
                .replaceWith(Response.noContent().build());
    }

    @POST
    @Path("/principals/{id}/enable")
    @RequireAdmin
    @Operation(
            summary = "Разблокировать принципала",
            description = "Переводит пользователя или API-клиента в ACTIVE."
    )
    @APIResponse(responseCode = "204", description = "Принципал разблокирован")
    @APIResponse(
            responseCode = "400",
            description = "Некорректный UUID",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Принципал не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> enablePrincipal(@PathParam("id") UUID id) {
        return principals.enable(context.actor(), id)
                .replaceWith(Response.noContent().build());
    }

    @PUT
    @Path("/users/{id}/password")
    @RequireAdmin
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Сбросить пароль пользователя",
            description = "Меняет пароль пользователя и отзывает все его refresh-сессии."
    )
    @APIResponse(responseCode = "204", description = "Пароль изменён")
    @APIResponse(
            responseCode = "400",
            description = "Некорректные данные или слабый пароль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Пользователь не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> resetPassword(
            @PathParam("id") UUID id,
            @NotNull @Valid ResetPasswordRequest request) {
        return principals.adminResetPassword(context.actor(), id, request)
                .replaceWith(Response.noContent().build());
    }

    @POST
    @Path("/clients")
    @RequireAdmin
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Создать API-клиента",
            description = "Создаёт API-клиента с ролями и возвращает секрет один раз. "
                    + "Роль account клиенту не назначается."
    )
    @APIResponse(
            responseCode = "201",
            description = "Клиент создан, секрет возвращён один раз",
            content = @Content(schema = @Schema(implementation = ClientResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректные данные, неизвестная или запрещённая роль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Клиент или пользователь с таким именем уже существует",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> createClient(@NotNull @Valid NewClientRequest request) {
        return clients.create(context.actor(), request)
                .map(client -> Response.created(
                                UriBuilder.fromPath("/v1/admin/principals/{id}").build(client.id()))
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .entity(client)
                        .build());
    }

    @POST
    @Path("/clients/{id}/secret")
    @RequireAdmin
    @Operation(
            summary = "Ротировать секрет API-клиента",
            description = "Заменяет секрет клиента и возвращает новый секрет один раз."
    )
    @APIResponse(
            responseCode = "200",
            description = "Секрет ротирован, новый секрет возвращён один раз",
            content = @Content(schema = @Schema(implementation = ClientSecretResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректный UUID",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Клиент не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> rotateClientSecret(@PathParam("id") UUID id) {
        return clients.rotateSecret(context.actor(), id)
                .map(secret -> Response.ok(secret)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/roles")
    @RequireAdmin
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Создать роль",
            description = "Создаёт новую роль проекта."
    )
    @APIResponse(
            responseCode = "201",
            description = "Роль создана",
            content = @Content(schema = @Schema(implementation = RoleDetailsResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректные данные",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Роль с таким именем уже существует",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> createRole(@NotNull @Valid NewRoleRequest request) {
        return roles.create(context.actor(), request)
                .map(role -> Response.status(Response.Status.CREATED)
                        .entity(role)
                        .build());
    }
}

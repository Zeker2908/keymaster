package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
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
import ru.zeker.keymaster.annotation.RequireIdentity;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.dto.request.AdminResetPasswordRequest;
import ru.zeker.keymaster.dto.request.NewUserRequest;
import ru.zeker.keymaster.dto.response.UserResponse;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.service.PrincipalService;

import java.util.UUID;

@Path("/v1/admin")
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "User registration", description = "Регистрация и пароль пользователей")
@SecurityRequirementsSet({
        @SecurityRequirement(name = "bearer")
})
@APIResponse(
        responseCode = "401",
        description = "Заголовки гейтвея отсутствуют или некорректны",
        content = @Content(schema = @Schema(implementation = ErrorResponse.class))
)
public class UserRegistrationResource {

    private final PrincipalService principals;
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

    @PUT
    @Path("/users/{id}/password")
    @RequireIdentity
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Сбросить пароль пользователя",
            description = "Меняет пароль пользователя и отзывает все его refresh-сессии. "
                    + "Доступно админу, а регистратору без admin — только если все проектные роли "
                    + "пользователя входят в делегированные роли регистратора."
    )
    @APIResponse(responseCode = "204", description = "Пароль изменён")
    @APIResponse(
            responseCode = "400",
            description = "Некорректные данные или слабый пароль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "403",
            description = "Нет делегаций или роли пользователя вне делегированного объёма",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Пользователь не найден",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "429",
            description = "Превышен лимит сброса паролей регистратором",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> resetPassword(
            @PathParam("id") UUID id,
            @NotNull @Valid AdminResetPasswordRequest request) {
        return principals.adminResetPassword(context.actor(), context.getRoles(), id, request)
                .replaceWith(Response.noContent().build());
    }
}

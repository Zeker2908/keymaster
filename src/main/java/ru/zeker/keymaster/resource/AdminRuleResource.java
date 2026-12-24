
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
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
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
import ru.zeker.keymaster.dto.request.NewRuleRequest;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.dto.response.RuleResponse;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.service.RuleService;

import java.util.UUID;

@Path("/v1/admin")
@RequireAdmin
@ApplicationScoped
@RequiredArgsConstructor
@Produces(MediaType.APPLICATION_JSON)
@Tag(name = "Admin rules", description = "Управление RBAC-правилами ролей и публичными правилами")
@SecurityRequirementsSet({
        @SecurityRequirement(name = "bearer")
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
public class AdminRuleResource {

    private final RuleService rules;
    private final RequestContext context;

    @GET
    @Path("/roles/{role}/rules")
    @Operation(
            summary = "Правила роли",
            description = "Возвращает правила указанной роли; можно отфильтровать по имени сервиса."
    )
    @APIResponse(
            responseCode = "200",
            description = "Страница правил роли",
            content = @Content(schema = @Schema(implementation = PageResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректные параметры пагинации",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "404",
            description = "Роль не найдена",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<PageResponse<RuleResponse>> listRoleRules(
            @PathParam("role")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String role,
            @QueryParam("service")
            @Pattern(regexp = Patterns.SERVICE_NAME, message = "must be a valid service name")
            String service,
            @QueryParam("page") @DefaultValue("0") @Min(0) int page,
            @QueryParam("size") @DefaultValue("20") @Min(1) @Max(200) int size) {
        return rules.listRoleRules(role, service, page, size);
    }

    @POST
    @Path("/roles/{role}/rules")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Добавить правило роли",
            description = "Добавляет правило роли. Роли admin и account защищены."
    )
    @APIResponse(
            responseCode = "201",
            description = "Правило добавлено",
            content = @Content(schema = @Schema(implementation = RuleResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректное правило",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Правило уже существует или роль защищена",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> addRoleRule(
            @PathParam("role")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String role,
            @NotNull @Valid NewRuleRequest request) {
        return rules.addRoleRule(context.actor(), role, request)
                .map(response -> Response.status(Response.Status.CREATED)
                        .entity(response)
                        .build());
    }

    @DELETE
    @Path("/roles/{role}/rules/{ruleId}")
    @Operation(
            summary = "Удалить правило роли",
            description = "Удаляет правило роли. Системные правила и роли admin/account защищены."
    )
    @APIResponse(responseCode = "204", description = "Правило удалено")
    @APIResponse(
            responseCode = "404",
            description = "Роль или правило не найдены",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Правило или роль защищены",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> deleteRoleRule(
            @PathParam("role")
            @Pattern(regexp = Patterns.ROLE_NAME, message = "must be a valid role name")
            String role,
            @PathParam("ruleId") UUID ruleId) {
        return rules.deleteRoleRule(context.actor(), role, ruleId)
                .replaceWith(Response.noContent().build());
    }

    @GET
    @Path("/rules/public")
    @Operation(
            summary = "Публичные правила",
            description = "Возвращает публичные правила; можно отфильтровать по имени сервиса."
    )
    @APIResponse(
            responseCode = "200",
            description = "Страница публичных правил",
            content = @Content(schema = @Schema(implementation = PageResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректные параметры пагинации",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<PageResponse<RuleResponse>> listPublicRules(
            @QueryParam("service")
            @Pattern(regexp = Patterns.SERVICE_NAME, message = "must be a valid service name")
            String service,
            @QueryParam("page") @DefaultValue("0") @Min(0) int page,
            @QueryParam("size") @DefaultValue("20") @Min(1) @Max(200) int size) {
        return rules.listPublicRules(service, page, size);
    }

    @POST
    @Path("/rules/public")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Добавить публичное правило",
            description = "Добавляет публичное правило. Широкие правила разрешены, но логируются."
    )
    @APIResponse(
            responseCode = "201",
            description = "Правило добавлено",
            content = @Content(schema = @Schema(implementation = RuleResponse.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Некорректное правило",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Правило уже существует или защищено",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> addPublicRule(@NotNull @Valid NewRuleRequest request) {
        return rules.addPublicRule(context.actor(), request)
                .map(response -> Response.status(Response.Status.CREATED)
                        .entity(response)
                        .build());
    }

    @DELETE
    @Path("/rules/public/{ruleId}")
    @Operation(
            summary = "Удалить публичное правило",
            description = "Удаляет публичное правило. Системные правила защищены."
    )
    @APIResponse(responseCode = "204", description = "Правило удалено")
    @APIResponse(
            responseCode = "404",
            description = "Правило не найдено",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "409",
            description = "Правило защищено",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> deletePublicRule(@PathParam("ruleId") UUID ruleId) {
        return rules.deletePublicRule(context.actor(), ruleId)
                .replaceWith(Response.noContent().build());
    }
}

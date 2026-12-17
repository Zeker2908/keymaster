
package ru.zeker.keymaster.resource;

import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.eclipse.microprofile.openapi.annotations.Operation;
import org.eclipse.microprofile.openapi.annotations.media.Content;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import org.eclipse.microprofile.openapi.annotations.responses.APIResponse;
import org.eclipse.microprofile.openapi.annotations.security.SecurityRequirement;
import org.eclipse.microprofile.openapi.annotations.security.SecurityRequirementsSet;
import org.eclipse.microprofile.openapi.annotations.tags.Tag;
import org.jboss.resteasy.reactive.RestForm;
import ru.zeker.keymaster.domain.Consts;
import ru.zeker.keymaster.domain.context.RequestContext;
import ru.zeker.keymaster.domain.oauth.TokenRequest;
import ru.zeker.keymaster.domain.oauth.TokenRequestParser;
import ru.zeker.keymaster.dto.request.LoginRequest;
import ru.zeker.keymaster.dto.request.RefreshRequest;
import ru.zeker.keymaster.dto.request.ResetPasswordRequest;
import ru.zeker.keymaster.dto.response.OAuth2Response;
import ru.zeker.keymaster.dto.response.TokensResponse;
import ru.zeker.keymaster.dto.response.WebTokenResponse;
import ru.zeker.keymaster.exception.ErrorCode;
import ru.zeker.keymaster.exception.KeyMasterException;
import ru.zeker.keymaster.exception.OAuth2Exception;
import ru.zeker.keymaster.exception.dto.ErrorResponse;
import ru.zeker.keymaster.exception.dto.OAuth2ErrorResponse;
import ru.zeker.keymaster.service.AuthService;
import ru.zeker.keymaster.service.CookieService;
import ru.zeker.keymaster.service.PrincipalService;
import ru.zeker.keymaster.service.TokenService;

import java.util.List;
import java.util.Optional;

@Path("/v1/auth")
@ApplicationScoped
@Produces(MediaType.APPLICATION_JSON)
@RequiredArgsConstructor
@Tag(name = "Auth", description = "Аутентификация и управление refresh-сессиями")
public class AuthResource {

    private final AuthService auth;
    private final CookieService cookies;
    private final PrincipalService principals;
    private final TokenService tokens;
    private final RequestContext context;

    @POST
    @Path("/login")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Логин",
            description = "Проверяет учётные данные и возвращает access и refresh-токены."
    )
    @APIResponse(
            responseCode = "200",
            description = "Токены выданы",
            content = @Content(schema = @Schema(implementation = TokensResponse.class))
    )
    @APIResponse(
            responseCode = "401",
            description = "Неверный логин или пароль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "429",
            description = "Слишком много попыток входа",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> login(@NotNull @Valid LoginRequest request) {
        return auth.login(context.actor(), request)
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/login")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Логин для web",
            description = "Возвращает access-токен и устанавливает refresh-токен в HttpOnly cookie."
    )
    @APIResponse(
            responseCode = "200",
            description = "Токен выдан, refresh-cookie установлена",
            content = @Content(schema = @Schema(implementation = WebTokenResponse.class))
    )
    @APIResponse(
            responseCode = "401",
            description = "Неверный логин или пароль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "429",
            description = "Слишком много попыток входа",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> loginWeb(@NotNull @Valid LoginRequest request) {
        return auth.login(context.actor(), request)
                .map(tokenResponse -> Response.ok(WebTokenResponse.of(tokenResponse))
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.refreshToken(tokenResponse.refreshToken()))
                        .build());
    }

    @POST
    @Path("/token")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Operation(
            summary = "Client credentials",
            description = "Выдаёт access-токен API-клиенту по grant_type=client_credentials. "
                    + "Клиент аутентифицируется только через HTTP Basic (client_secret_basic)."
    )
    @APIResponse(
            responseCode = "200",
            description = "Токен выдан",
            content = @Content(schema = @Schema(implementation = OAuth2Response.class))
    )
    @APIResponse(
            responseCode = "400",
            description = "Ошибка OAuth2-запроса",
            content = @Content(schema = @Schema(implementation = OAuth2ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "401",
            description = "Ошибка аутентификации клиента",
            content = @Content(schema = @Schema(implementation = OAuth2ErrorResponse.class))
    )
    @APIResponse(
            responseCode = "429",
            description = "Слишком много попыток получения токена",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> loginBySecret(
            @Context HttpHeaders headers,
            @RestForm("grant_type") List<String> grantTypes,
            @RestForm("client_id") List<String> clientIds,
            @RestForm("client_secret") List<String> clientSecrets
    ) {
        TokenRequest request = TokenRequestParser.parse(
                headers.getRequestHeader(HttpHeaders.AUTHORIZATION),
                grantTypes,
                clientIds,
                clientSecrets
        );

        return tokens.issue(context.actor(), request)
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .header("Pragma", "no-cache")
                        .build());
    }

    @POST
    @Path("/refresh")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Обновить токены",
            description = "Ротирует refresh-токен и возвращает новую пару токенов."
    )
    @APIResponse(
            responseCode = "200",
            description = "Токены обновлены",
            content = @Content(schema = @Schema(implementation = TokensResponse.class))
    )
    @APIResponse(
            responseCode = "401",
            description = "Refresh-токен недействителен или уже использован",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> refresh(@NotNull @Valid RefreshRequest request) {
        return auth.refresh(request.refreshToken())
                .map(tokenResponse -> Response.ok(tokenResponse)
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/refresh")
    @Operation(
            summary = "Обновить токены для web",
            description = "Берёт refresh-токен из cookie, ротирует его и обновляет cookie."
    )
    @APIResponse(
            responseCode = "200",
            description = "Токен обновлён, refresh-cookie ротирована",
            content = @Content(schema = @Schema(implementation = WebTokenResponse.class))
    )
    @APIResponse(
            responseCode = "401",
            description = "Refresh-токен отсутствует или недействителен",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> refreshWeb(@Context HttpHeaders headers) {
        return cookies.refreshToken(headers)
                .map(auth::refresh)
                .orElseGet(() -> Uni.createFrom().failure(
                        new KeyMasterException(ErrorCode.INVALID_REFRESH_TOKEN)))
                .map(tokenResponse -> Response.ok(WebTokenResponse.of(tokenResponse))
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.refreshToken(tokenResponse.refreshToken()))
                        .build());
    }

    @POST
    @Path("/logout")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Выход",
            description = "Отзывает переданный refresh-токен."
    )
    @APIResponse(responseCode = "204", description = "Сессия завершена")
    public Uni<Response> logout(RefreshRequest request) {
        return Optional.ofNullable(request)
                .map(RefreshRequest::refreshToken)
                .filter(StringUtils::isNotBlank)
                .map(auth::logout)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/logout")
    @Operation(
            summary = "Выход для web",
            description = "Отзывает refresh-токен из cookie и очищает cookie."
    )
    @APIResponse(responseCode = "204", description = "Сессия завершена, cookie очищена")
    public Uni<Response> logout(@Context HttpHeaders headers) {
        return cookies.refreshToken(headers)
                .map(auth::logout)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.clearRefreshToken())
                        .build());
    }

    @POST
    @Path("/logout/all")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Выход из всех сессий",
            description = "Отзывает все refresh-сессии, связанные с переданным токеном."
    )
    @APIResponse(responseCode = "204", description = "Все сессии завершены")
    public Uni<Response> logoutAll(RefreshRequest request) {
        return Optional.ofNullable(request)
                .map(RefreshRequest::refreshToken)
                .filter(StringUtils::isNotBlank)
                .map(auth::logoutAll)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }

    @POST
    @Path("/web/logout/all")
    @Operation(
            summary = "Выход из всех сессий для web",
            description = "Отзывает все refresh-сессии из cookie и очищает cookie."
    )
    @APIResponse(responseCode = "204", description = "Все сессии завершены, cookie очищена")
    public Uni<Response> logoutAll(@Context HttpHeaders headers) {
        return cookies.refreshToken(headers)
                .map(auth::logoutAll)
                .orElseGet(() -> Uni.createFrom().voidItem())
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .cookie(cookies.clearRefreshToken())
                        .build());
    }

    @POST
    @Path("/password")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(
            summary = "Сменить свой пароль",
            description = "Меняет пароль текущего пользователя и отзывает все его refresh-сессии. "
                    + "Требует заголовки гейтвея и роль account."
    )
    @SecurityRequirementsSet({
            @SecurityRequirement(name = "X-User-Id"),
            @SecurityRequirement(name = "X-User-Roles")
    })
    @APIResponse(responseCode = "204", description = "Пароль изменён, сессии отозваны")
    @APIResponse(
            responseCode = "401",
            description = "Пользователь не аутентифицирован или неверный текущий пароль",
            content = @Content(schema = @Schema(implementation = ErrorResponse.class))
    )
    public Uni<Response> resetPassword(@NotNull @Valid ResetPasswordRequest request) {
        return principals.resetPassword(context.actor(), request)
                .replaceWith(Response.noContent()
                        .header(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE)
                        .build());
    }
}

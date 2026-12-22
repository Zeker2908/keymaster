package ru.zeker.keymaster.exception.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

@RegisterForReflection
@JsonInclude(JsonInclude.Include.NON_NULL)
@Schema(description = "Ответ с ошибкой для OAuth2 авторизации")
public record OAuth2ErrorResponse(
        @Schema(description = "Код ошибки по RFC 6749", example = "invalid_grant")
        String error,

        @JsonProperty("error_description")
        @Schema(description = "Человекочитаемое описание ошибки", example = "The provided grant or refresh token is invalid")
        String errorDescription,

        @JsonProperty("error_uri")
        @Schema(description = "Ссылка на документацию с описанием ошибки", example = "https://docs.example.com/oauth/errors/invalid_grant")
        String errorUri
) {

}

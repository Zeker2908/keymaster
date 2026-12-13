package ru.zeker.keymaster;

import jakarta.ws.rs.core.Application;
import org.eclipse.microprofile.openapi.annotations.OpenAPIDefinition;
import org.eclipse.microprofile.openapi.annotations.enums.SecuritySchemeIn;
import org.eclipse.microprofile.openapi.annotations.enums.SecuritySchemeType;
import org.eclipse.microprofile.openapi.annotations.info.Info;
import org.eclipse.microprofile.openapi.annotations.security.SecurityScheme;
import org.eclipse.microprofile.openapi.annotations.security.SecuritySchemes;

@OpenAPIDefinition(
        info = @Info(
                title = "Keymaster API",
                version = "1.0.0",
                description = """
                        Identity & Access Service: выдача JWT, публикация JWKS и управление
                        пользователями, ролями и правилами доступа для API-гейтвея.

                        Доступ к административным операциям проверяется по заголовкам
                        `X-User-Id` и `X-User-Roles`, которые проставляет гейтвей.
                        """
        )
)
@SecuritySchemes({
        @SecurityScheme(
                securitySchemeName = "X-User-Id",
                type = SecuritySchemeType.APIKEY,
                in = SecuritySchemeIn.HEADER,
                apiKeyName = "X-User-Id",
                description = "UUID пользователя, который проставляет гейтвей"
        ),
        @SecurityScheme(
                securitySchemeName = "X-User-Roles",
                type = SecuritySchemeType.APIKEY,
                in = SecuritySchemeIn.HEADER,
                apiKeyName = "X-User-Roles",
                description = "Роли пользователя через запятую, которые проставляет гейтвей"
        )
})
public class KeymasterApplication extends Application {
}

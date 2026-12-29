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
                // Overridden at build time by quarkus.smallrye-openapi.info-version.
                version = "",
                description = """
                        Identity & Access Service: выдача JWT, публикация JWKS и управление
                        пользователями, ролями и правилами доступа для API-гейтвея.

                        Доступ к административным операциям проверяется по заголовкам
                        `X-User-Id` и `X-User-Roles`, которые проставляет гейтвей.
                        """
        )
)
@SecurityScheme(
        securitySchemeName = "bearer",
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",
        bearerFormat = "JWT"
)
public class KeymasterApplication extends Application {
}

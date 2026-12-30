package ru.zeker.keymaster;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;

@QuarkusTest
class OpenApiTest {

    @Test
    void openApiDocumentIsPublished() {
        given()
                .when().get("/q/openapi?format=json")
                .then().statusCode(200)
                .body("openapi", notNullValue())
                .body("info.title", equalTo("Keymaster API"))
                .body("info.version", equalTo("1.5.0"))
                .body("paths.'/api/keymaster/v1/auth/web/login'", notNullValue())
                .body("paths.'/api/keymaster/v1/auth/login/totp'", notNullValue())
                .body("paths.'/api/keymaster/v1/auth/web/login/totp'", notNullValue())
                .body("paths.'/api/keymaster/v1/auth/totp/setup'", notNullValue())
                .body("paths.'/api/keymaster/v1/auth/totp/confirm'", notNullValue())
                .body("paths.'/api/keymaster/v1/auth/totp/disable'", notNullValue())
                .body("paths.'/api/keymaster/v1/auth/totp/recovery-codes/regenerate'", notNullValue())
                .body("paths.'/api/keymaster/v1/admin/users/{id}/totp'.delete.responses.204", notNullValue())
                .body("components.securitySchemes.bearer.scheme", equalTo("bearer"));
    }

    @Test
    void swaggerUiIsPublished() {
        given()
                .redirects().follow(true)
                .when().get("/q/swagger-ui/")
                .then().statusCode(200);
    }
}

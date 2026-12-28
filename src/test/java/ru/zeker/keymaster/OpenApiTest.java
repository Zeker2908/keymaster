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

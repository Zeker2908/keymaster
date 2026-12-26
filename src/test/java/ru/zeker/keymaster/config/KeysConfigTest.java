package ru.zeker.keymaster.config;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

@QuarkusTest
class KeysConfigTest {

    @Inject
    KeysConfig config;

    @Test
    void toStringDoesNotExposeMasterKeys() {
        String masterKeys = config.masterKeys();
        assertNotNull(masterKeys);

        assertDoesNotContainSecrets(config.toString(), masterKeys,
                "Ds3ccB4+gFE5OGiunazpLYqO2yzLxbwVIaNlWMmYex4=");
    }

    private static void assertDoesNotContainSecrets(String text, String... secrets) {
        assertNotNull(text);

        for (String secret : secrets) {
            assertFalse(text.contains(secret),
                    () -> "secret leaked into config toString(): " + text);
        }
    }
}

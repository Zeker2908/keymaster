package ru.zeker.keymaster.service.key;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.domain.key.KeyState;
import ru.zeker.keymaster.domain.key.SigningKeyView;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

@QuarkusTest
@TestProfile(SigningKeyRotationScheduledTickIntegrationTest.Profile.class)
class SigningKeyRotationScheduledTickIntegrationTest extends SigningKeyIntegrationTestBase {

    @Inject
    KeysConfig keysConfig;

    @Test
    void scheduledTickCreatesSuccessorWithoutManualInvocation() throws Throwable {
        Instant activateAt = Instant.now().minus(Duration.ofDays(2));
        String activeKid = createActiveKey(activateAt);
        StoredKey active = loadStoredKey(activeKid);

        awaitKeyCount(2L, Duration.ofSeconds(30));

        SigningKeyView successor = run(() -> keys.list()).stream()
                .filter(view -> !view.kid().equals(activeKid))
                .findFirst()
                .orElseThrow(() -> new AssertionError("scheduled tick must create a successor"));
        assertEquals(KeyState.PLANNED, successor.state());

        StoredKey stored = loadStoredKey(successor.kid());
        assertNull(stored.revokedAt());
        assertEquals(active.activateAt().toInstant().plus(keysConfig.rotationPeriod()),
                stored.activateAt().toInstant());
        assertEquals(stored.activateAt().toInstant(),
                loadStoredKey(activeKid).retireAt().toInstant());
        assertEquals(1L, auditCount("key.created", successor.kid()));

        Thread.sleep(1500);
        assertEquals(2L, count("SELECT count(*) AS c FROM keymaster.signing_key"),
                "repeated scheduled ticks must not create extra keys");
    }

    private void awaitKeyCount(long expected, Duration timeout) throws InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            if (count("SELECT count(*) AS c FROM keymaster.signing_key") == expected) {
                return;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("expected " + expected + " signing keys after " + timeout);
    }

    public static class Profile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "keymaster.keys.rotation-scheduler-enabled", "true",
                    "keymaster.keys.rotation-check-interval", "PT1S",
                    "keymaster.keys.rotation-initial-delay", "PT0S",
                    "keymaster.bootstrap.signing-key.enabled", "false"
            );
        }
    }
}

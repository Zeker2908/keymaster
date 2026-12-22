package ru.zeker.keymaster.e2e;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.SigningKeyIntegrationTestBase;
import ru.zeker.keymaster.SigningKeyTestStore.StoredKey;
import ru.zeker.keymaster.domain.context.Actor;
import ru.zeker.keymaster.domain.jwt.Subject;
import ru.zeker.keymaster.domain.key.SigningKeyData;
import ru.zeker.keymaster.domain.key.SigningKeyView;
import ru.zeker.keymaster.service.jwt.AccessTokenFactory;
import ru.zeker.keymaster.service.key.ActiveKeyResolver;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
@TestProfile(RealGatewayRotationE2ETest.CompressedTimingProfile.class)
class RealGatewayRotationE2ETest extends SigningKeyIntegrationTestBase {

    private static final String GATEWAY_IMAGE = "zeker2908/gatekeeper:latest";
    private static final String JAVA_HTTP = "http://127.0.0.1:";

    @TestHTTPResource("/")
    URI testUri;

    @Inject
    ActiveKeyResolver activeKeyResolver;

    @Inject
    AccessTokenFactory tokenFactory;

    @Test
    void tokenIssuedBeforeSwitchWorksAfterSwitchAndFailsAfterOldKeyLeavesGatewayJwks()
            throws Throwable {
        Assumptions.assumeTrue(dockerAvailable(), "docker is required for real-gateway E2E");
        Assumptions.assumeTrue(dockerImageAvailable(GATEWAY_IMAGE),
                "gatekeeper image is required for real-gateway E2E: " + GATEWAY_IMAGE);

        Instant now = Instant.now();
        String oldKid = createActiveKey(now.minus(Duration.ofMinutes(5)));
        SigningKeyView planned = run(() -> keys.scheduleSuccessor(Actor.SYSTEM, null, null));
        backdatePublish(planned.kid(), now.minus(Duration.ofMinutes(1)));
        String successorKid = planned.kid();

        URI keymasterRoot = URI.create(JAVA_HTTP + testUri.getPort());
        URI keymasterBase = URI.create(keymasterRoot + "/api/keymaster");
        int gatewayPort = freePort();
        String gatewayBase = JAVA_HTTP + gatewayPort;
        String containerName = "keymaster-e2e-" + UUID.randomUUID().toString().substring(0, 8);
        Path gatewayLog = Files.createTempFile("gatekeeper-e2e-", ".log");

        Process gateway = null;
        try {
            gateway = startGateway(containerName, gatewayPort, keymasterRoot, gatewayLog);

            HttpClient http = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(1))
                    .build();

            waitForReady(http, gatewayBase, gatewayLog, Duration.ofSeconds(45));
            waitForFirstJwksRefresh(gatewayLog, Duration.ofSeconds(10));

            long refreshesBeforeSwitch = countOccurrences(gatewayLog, "jwks refreshed");
            if (refreshesBeforeSwitch == 0) {
                waitForOccurrences(gatewayLog, "jwks refreshed", 1, Duration.ofSeconds(15));
            }

            SigningKeyData oldData = run(() -> activeKeyResolver.activeKey(Instant.now()));
            assertEquals(oldKid, oldData.kid());
            Subject subject = new Subject(UUID.randomUUID(), null, List.of("admin"));
            SignedJWT oldJwt = (SignedJWT) tokenFactory.issue(oldData, subject, Instant.now());
            String oldToken = oldJwt.serialize();

            HttpResponse<String> beforeSwitch = getAdminKeys(http, gatewayBase, oldToken);
            assertEquals(200, beforeSwitch.statusCode(),
                    () -> "old token must authenticate before switch: " + beforeSwitch.body());

            long refreshesAtRevoke = countOccurrences(gatewayLog, "jwks refreshed");

            HttpResponse<String> revoke = http.send(
                    HttpRequest.newBuilder(URI.create(
                                    gatewayBase + "/api/keymaster/v1/admin/keys/" + oldKid + "/revoke"))
                            .timeout(Duration.ofSeconds(5))
                            .header("Authorization", "Bearer " + oldToken)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(204, revoke.statusCode(),
                    () -> "revoking active key via gateway failed: " + revoke.body());

            SigningKeyData newData = run(() -> activeKeyResolver.activeKey(Instant.now()));
            assertEquals(successorKid, newData.kid());
            SignedJWT newJwt = (SignedJWT) tokenFactory.issue(newData, subject, Instant.now());
            String newToken = newJwt.serialize();

            HttpResponse<String> oldAfterSwitch = getAdminKeys(http, gatewayBase, oldToken);
            assertEquals(200, oldAfterSwitch.statusCode(),
                    () -> "old token must still work right after switch: " + oldAfterSwitch.body());
            HttpResponse<String> newAfterSwitch = getAdminKeys(http, gatewayBase, newToken);
            assertEquals(200, newAfterSwitch.statusCode(),
                    () -> "new token must work right after switch: " + newAfterSwitch.body());

            JWKSet keymasterJwks = fetchKeymasterJwks(http, keymasterBase);
            assertNull(keymasterJwks.getKeyByKeyId(oldKid));
            assertNotNull(keymasterJwks.getKeyByKeyId(successorKid));

            waitForOccurrences(gatewayLog, "jwks refreshed", refreshesAtRevoke + 1, Duration.ofSeconds(15));
            assertTrue(Instant.now().isBefore(oldJwt.getJWTClaimsSet().getExpirationTime().toInstant()),
                    "old token must still be unexpired when gateway drops the old key");

            HttpResponse<String> oldAfterRefresh = getAdminKeys(http, gatewayBase, oldToken);
            assertEquals(401, oldAfterRefresh.statusCode(),
                    () -> "old token must be rejected after old key leaves gateway JWKS: "
                            + oldAfterRefresh.body());

            HttpResponse<String> newAfterRefresh = getAdminKeys(http, gatewayBase, newToken);
            assertEquals(200, newAfterRefresh.statusCode(),
                    () -> "new token must keep working after refresh: " + newAfterRefresh.body());

            StoredKey oldStored = loadStoredKey(oldKid);
            assertNotNull(oldStored.revokedAt());
            assertFalse(oldStored.revokedAt().toInstant().isAfter(Instant.now()));
        } finally {
            stopGateway(containerName, gateway, gatewayLog);
        }
    }

    private Process startGateway(
            String containerName,
            int gatewayPort,
            URI keymasterRoot,
            Path output
    ) throws IOException {
        String root = keymasterRoot.toString();
        String api = root + "/api/keymaster";
        List<String> command = List.of(
                "docker", "run", "--rm",
                "--name", containerName,
                "--network", "host",
                "-e", "BIND_ADDR=127.0.0.1:" + gatewayPort,
                "-e", "UPSTREAM_URL=" + root,
                "-e", "UPSTREAM_SERVICE_NAME=keymaster",
                "-e", "RULES_URL=" + api + "/v1/rules",
                "-e", "JWKS_URL=" + api + "/v1/jwks",
                "-e", "JWT_ISSUER=keymaster",
                "-e", "JWT_AUDIENCE=gatekeeper",
                "-e", "JWT_ALGORITHMS=RS256",
                "-e", "RULES_REFRESH_SECS=1",
                "-e", "JWKS_REFRESH_SECS=5",
                "-e", "TRUSTED_PROXIES=",
                "-e", "RUST_LOG=info",
                GATEWAY_IMAGE
        );

        return new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(output.toFile())
                .start();
    }

    private static void stopGateway(String containerName, Process gateway, Path output) {
        try {
            new ProcessBuilder("docker", "rm", "-f", containerName)
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start()
                    .waitFor(10, TimeUnit.SECONDS);
        } catch (IOException | InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }

        if (gateway != null) {
            gateway.destroyForcibly();
            try {
                gateway.waitFor(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        try {
            Files.deleteIfExists(output);
        } catch (IOException ignored) {
        }
    }

    private static void waitForReady(
            HttpClient http,
            String gatewayBase,
            Path gatewayLog,
            Duration timeout
    ) throws Exception {
        Instant deadline = Instant.now().plus(timeout);
        Throwable lastFailure = null;

        while (Instant.now().isBefore(deadline)) {
            try {
                HttpResponse<String> response = http.send(
                        HttpRequest.newBuilder(URI.create(gatewayBase + "/health/ready"))
                                .timeout(Duration.ofSeconds(1))
                                .GET()
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() == 200) {
                    return;
                }
            } catch (IOException e) {
                lastFailure = e;
            }
            Thread.sleep(100);
        }

        throw new AssertionError("gatekeeper did not become ready; log:\n" + readLog(gatewayLog),
                lastFailure);
    }

    private static void waitForFirstJwksRefresh(Path gatewayLog, Duration timeout)
            throws Exception {
        waitForOccurrences(gatewayLog, "jwks refreshed", 1, timeout);
    }

    private static void waitForOccurrences(Path gatewayLog, String needle, long expected, Duration timeout)
            throws Exception {
        Instant deadline = Instant.now().plus(timeout);
        while (Instant.now().isBefore(deadline)) {
            if (countOccurrences(gatewayLog, needle) >= expected) {
                return;
            }
            Thread.sleep(100);
        }
        throw new AssertionError("gateway log did not contain '" + needle + "' x" + expected
                + " within " + timeout + "; log:\n" + readLog(gatewayLog));
    }

    private static long countOccurrences(Path file, String needle) {
        String text = readLog(file);
        long count = 0;
        for (int index = text.indexOf(needle); index >= 0; index = text.indexOf(needle, index + needle.length())) {
            count++;
        }
        return count;
    }

    private static String readLog(Path file) {
        try {
            return Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }

    private static HttpResponse<String> getAdminKeys(
            HttpClient http,
            String gatewayBase,
            String token
    ) throws Exception {
        return http.send(
                HttpRequest.newBuilder(URI.create(gatewayBase + "/api/keymaster/v1/admin/keys"))
                        .timeout(Duration.ofSeconds(5))
                        .header("Authorization", "Bearer " + token)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static JWKSet fetchKeymasterJwks(HttpClient http, URI keymasterBase) throws Exception {
        HttpResponse<String> response = http.send(
                HttpRequest.newBuilder(keymasterBase.resolve("/api/keymaster/v1/jwks"))
                        .timeout(Duration.ofSeconds(5))
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), () -> "keymaster JWKS failed: " + response.body());
        return JWKSet.parse(response.body());
    }

    private static boolean dockerAvailable() {
        return commandSucceeds("docker", "info");
    }

    private static boolean dockerImageAvailable(String image) {
        return commandSucceeds("docker", "image", "inspect", image);
    }

    private static boolean commandSucceeds(String... command) {
        try {
            Process process = new ProcessBuilder(command)
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start();
            return process.waitFor(10, TimeUnit.SECONDS) && process.exitValue() == 0;
        } catch (IOException | InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            socket.setReuseAddress(true);
            return socket.getLocalPort();
        }
    }

    public static class CompressedTimingProfile implements QuarkusTestProfile {

        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "keymaster.keys.jwks-poll-interval", "PT5S",
                    "keymaster.keys.leeway", "PT2S",
                    "keymaster.keys.max-access-ttl", "PT10S",
                    "keymaster.bootstrap.signing-key.enabled", "false"
            );
        }
    }
}

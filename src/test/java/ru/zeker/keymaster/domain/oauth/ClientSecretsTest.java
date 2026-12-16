package ru.zeker.keymaster.domain.oauth;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClientSecretsTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @Test
    void generatesUrlSafeSecretsOfFixedLength() {
        String first = ClientSecrets.generate(RANDOM);
        String second = ClientSecrets.generate(RANDOM);

        assertTrue(ClientSecrets.isValidFormat(first));
        assertEquals(43, first.length());
        assertNotEquals(first, second);

        Set<String> unique = new HashSet<>();
        for (int i = 0; i < 100; i++) {
            assertTrue(unique.add(ClientSecrets.generate(RANDOM)));
        }
    }

    @Test
    void hashesWithSha256Hex() {
        String secret = ClientSecrets.generate(RANDOM);
        String hash = ClientSecrets.hash(secret);

        assertEquals(64, hash.length());
        assertTrue(hash.matches("^[0-9a-f]{64}$"));
        assertNotEquals(secret, hash);
    }

    @Test
    void verifiesSecretAgainstHashInBothArgumentOrders() {
        String secret = ClientSecrets.generate(RANDOM);
        String hash = ClientSecrets.hash(secret);

        assertTrue(ClientSecrets.verify(hash, secret));
        assertTrue(ClientSecrets.verify(secret, hash));
        assertFalse(ClientSecrets.verify(hash, ClientSecrets.generate(RANDOM)));
    }

    @Test
    void rejectsInvalidSecretFormatBeforeHashing() {
        String hash = ClientSecrets.hash(ClientSecrets.generate(RANDOM));

        assertFalse(ClientSecrets.verify(hash, "short"));
        assertFalse(ClientSecrets.verify(hash, "A".repeat(43)));
        assertFalse(ClientSecrets.verify(hash, " " + "a".repeat(42)));
        assertFalse(ClientSecrets.verify(hash, null));
        assertFalse(ClientSecrets.verify(null, ClientSecrets.generate(RANDOM)));
        assertFalse(ClientSecrets.verify("not-a-hash", ClientSecrets.generate(RANDOM)));
    }
}

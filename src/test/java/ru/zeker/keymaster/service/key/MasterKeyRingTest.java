package ru.zeker.keymaster.service.key;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Base64;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MasterKeyRingTest {

    private static final String KEY_1 = base64Key((byte) 0x11);
    private static final String KEY_2 = base64Key((byte) 0x22);

    @Test
    void parsesRingAndExposesActiveVersionAndVersionsOnly() {
        String json = ring(2, "1", KEY_1, "2", KEY_2);

        MasterKeyRing ring = MasterKeyRing.parse(json);

        assertEquals(2, ring.activeVersion());
        assertEquals(Set.of(1, 2), ring.versions());
        assertTrue(ring.hasVersion(1));
        assertTrue(ring.hasVersion(2));
        assertFalse(ring.hasVersion(3));
        assertFalse(ring.toString().contains(KEY_1));
        assertFalse(ring.toString().contains(KEY_2));
    }

    @Test
    void rejectsInvalidJsonAndShape() {
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(null));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(""));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse("not json"));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse("[]"));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(ring(1, "1", KEY_1).replace("{\"active_version\":1,", "{")));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(
                "{\"active_version\":1,\"keys\":{}}"));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(
                "{\"active_version\":1,\"keys\":[]}"));
    }

    @Test
    void rejectsInvalidVersionsAndMissingActiveVersion() {
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(ring(0, "1", KEY_1)));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(ring(-1, "1", KEY_1)));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(
                "{\"active_version\":2,\"keys\":{\"1\":\"" + KEY_1 + "\"}}"));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(ring(1, "0", KEY_1)));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(ring(1, "x", KEY_1)));
    }

    @Test
    void rejectsDuplicateVersionsAndDuplicateJsonFields() {
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(
                ring(1, "1", KEY_1, "01", KEY_2)));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(
                "{\"active_version\":1,\"keys\":{\"1\":\"" + KEY_1
                        + "\",\"1\":\"" + KEY_2 + "\"}}"));
        assertThrows(IllegalStateException.class, () -> MasterKeyRing.parse(
                "{\"active_version\":1,\"active_version\":2,\"keys\":{\"1\":\"" + KEY_1 + "\"}}"));
    }

    @Test
    void rejectsInvalidKeysWithoutLeakingSecrets() {
        String badBase64 = "not-base64-secret";
        String shortKey = base64(new byte[31]);
        String longKey = base64(new byte[33]);

        for (String invalid : new String[]{badBase64, shortKey, longKey}) {
            IllegalStateException failure = assertThrows(IllegalStateException.class,
                    () -> MasterKeyRing.parse(ring(1, "1", invalid)));
            assertFalse(failure.getMessage().contains(invalid),
                    () -> "secret leaked into error: " + failure.getMessage());
        }
        assertThrows(IllegalStateException.class,
                () -> MasterKeyRing.parse(ring(1, "1", "")));
    }

    @Test
    void invalidJsonErrorDoesNotContainSource() {
        String secret = "{\"keys\":{\"1\":\"" + KEY_1 + "\"}";
        IllegalStateException failure = assertThrows(IllegalStateException.class,
                () -> MasterKeyRing.parse(secret));
        assertFalse(failure.getMessage().contains(KEY_1));
    }

    private static String ring(int activeVersion, String... versionKeyPairs) {
        StringBuilder keys = new StringBuilder("{");
        for (int i = 0; i < versionKeyPairs.length; i += 2) {
            if (i > 0) {
                keys.append(',');
            }
            keys.append('"').append(versionKeyPairs[i]).append("\":\"")
                    .append(versionKeyPairs[i + 1]).append('"');
        }
        keys.append('}');
        return "{\"active_version\":" + activeVersion + ",\"keys\":" + keys + "}";
    }

    private static String base64Key(byte fill) {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, fill);
        return base64(key);
    }

    private static String base64(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }
}

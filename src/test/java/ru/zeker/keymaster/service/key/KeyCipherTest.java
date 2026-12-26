package ru.zeker.keymaster.service.key;

import org.junit.jupiter.api.Test;
import ru.zeker.keymaster.domain.key.EncryptedKey;
import ru.zeker.keymaster.domain.key.GeneratedKey;
import ru.zeker.keymaster.exception.KeyDecryptionException;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KeyCipherTest {

    private static final String KID = "test-kid";
    private static final int MASTER_KEY_SIZE = 32;

    private static final String MASTER_KEY = base64Key((byte) 0x11);
    private static final String OTHER_MASTER_KEY = base64Key((byte) 0x22);

    private static final SecureRandom RANDOM = new SecureRandom();

    @Test
    void encryptAndDecryptRoundTrip() {
        KeyCipher cipher = cipher(ring(1, 1, MASTER_KEY));
        byte[] plaintext = "private-key-material".getBytes(StandardCharsets.UTF_8);

        EncryptedKey encrypted = cipher.encrypt(plaintext, KID);

        assertArrayEquals(plaintext, cipher.decrypt(encrypted, KID, 1));
    }

    @Test
    void decryptWithForeignMasterKeyFails() {
        KeyCipher encryptingCipher = cipher(ring(1, 1, MASTER_KEY));
        KeyCipher foreignCipher = cipher(ring(1, 1, OTHER_MASTER_KEY));

        EncryptedKey encrypted = encryptingCipher.encrypt(plaintext(), KID);

        assertThrows(KeyDecryptionException.class,
                () -> foreignCipher.decrypt(encrypted, KID, 1));
    }

    @Test
    void decryptsOldVersionWithPreviousKeyAndEncryptsWithActiveKey() {
        KeyCipher oldCipher = cipher(ring(1, 1, MASTER_KEY));
        KeyCipher rotatingCipher = cipher(ring(2, 1, MASTER_KEY, OTHER_MASTER_KEY));

        byte[] plaintext = plaintext();
        EncryptedKey oldEncrypted = oldCipher.encrypt(plaintext, KID);
        EncryptedKey newEncrypted = rotatingCipher.encrypt(plaintext, KID);

        assertArrayEquals(plaintext, rotatingCipher.decrypt(oldEncrypted, KID, 1));
        assertArrayEquals(plaintext, rotatingCipher.decrypt(newEncrypted, KID, 2));
        assertThrows(KeyDecryptionException.class,
                () -> rotatingCipher.decrypt(newEncrypted, KID, 1),
                "ciphertext of the active version must not decrypt with the old key");

        KeyCipher oldOnlyCipher = cipher(ring(1, 1, MASTER_KEY));
        assertThrows(KeyDecryptionException.class,
                () -> oldOnlyCipher.decrypt(newEncrypted, KID, 2),
                "missing master key version must fail closed");
        assertThrows(KeyDecryptionException.class,
                () -> rotatingCipher.decrypt(oldEncrypted, KID, 99),
                "unknown master key version must fail closed");
    }

    @Test
    void decryptWithModifiedCiphertextFails() {
        KeyCipher cipher = cipher(ring(1, 1, MASTER_KEY));
        EncryptedKey encrypted = cipher.encrypt(plaintext(), KID);

        byte[] modifiedCiphertext = encrypted.ciphertext();
        modifiedCiphertext[0] ^= 0x01;
        EncryptedKey tampered = new EncryptedKey(
                modifiedCiphertext,
                encrypted.nonce()
        );

        assertThrows(KeyDecryptionException.class, () -> cipher.decrypt(tampered, KID, 1));
    }

    @Test
    void decryptWithModifiedNonceFails() {
        KeyCipher cipher = cipher(ring(1, 1, MASTER_KEY));
        EncryptedKey encrypted = cipher.encrypt(plaintext(), KID);

        byte[] modifiedNonce = encrypted.nonce();
        modifiedNonce[0] ^= 0x01;
        EncryptedKey tampered = new EncryptedKey(
                encrypted.ciphertext(),
                modifiedNonce
        );

        assertThrows(KeyDecryptionException.class, () -> cipher.decrypt(tampered, KID, 1));
    }

    @Test
    void decryptWithSubstitutedKidFails() {
        KeyCipher cipher = cipher(ring(1, 1, MASTER_KEY));
        EncryptedKey encrypted = cipher.encrypt(plaintext(), KID);

        assertThrows(KeyDecryptionException.class,
                () -> cipher.decrypt(encrypted, "another-kid", 1));
    }

    @Test
    void tenThousandEncryptionsNeverRepeatNonce() {
        KeyCipher cipher = cipher(ring(1, 1, MASTER_KEY));
        byte[] plaintext = plaintext();
        int encryptions = 10_000;

        Set<String> nonces = new HashSet<>(encryptions * 2);
        for (int i = 0; i < encryptions; i++) {
            EncryptedKey encrypted = cipher.encrypt(plaintext, KID);
            String nonce = Base64.getEncoder().encodeToString(encrypted.nonce());

            assertTrue(nonces.add(nonce), () -> "nonce repeated after " + nonces.size() + " encryptions");
        }

        assertEquals(encryptions, nonces.size());
    }

    @Test
    void secretsDoNotLeakIntoToStringExceptionsOrLogs() {
        KeyCipher cipher = cipher(ring(2, 1, MASTER_KEY, OTHER_MASTER_KEY));
        byte[] plaintext = plaintext();
        EncryptedKey encrypted = cipher.encrypt(plaintext, KID);

        String ciphertextBase64 = Base64.getEncoder().encodeToString(encrypted.ciphertext());
        String nonceBase64 = Base64.getEncoder().encodeToString(encrypted.nonce());

        assertSafe(encrypted.toString(), MASTER_KEY, OTHER_MASTER_KEY, ciphertextBase64, nonceBase64);

        GeneratedKey generatedKey = new GeneratedKey(
                KID,
                plaintext.clone(),
                plaintext.clone()
        );
        assertSafe(generatedKey.toString(),
                MASTER_KEY,
                OTHER_MASTER_KEY,
                Base64.getEncoder().encodeToString(plaintext),
                hex(plaintext));

        Logger rootLogger = Logger.getLogger("");
        CapturingHandler logs = new CapturingHandler();
        rootLogger.addHandler(logs);
        try {
            KeyCipher foreignCipher = cipher(ring(1, 1, OTHER_MASTER_KEY));
            KeyDecryptionException exception = assertThrows(KeyDecryptionException.class,
                    () -> foreignCipher.decrypt(encrypted, KID, 2));

            assertSafe(throwableText(exception),
                    MASTER_KEY,
                    OTHER_MASTER_KEY,
                    ciphertextBase64,
                    nonceBase64,
                    Base64.getEncoder().encodeToString(plaintext),
                    hex(plaintext));
        } finally {
            rootLogger.removeHandler(logs);
        }

        assertSafe(logs.text(),
                MASTER_KEY,
                OTHER_MASTER_KEY,
                ciphertextBase64,
                nonceBase64,
                Base64.getEncoder().encodeToString(plaintext),
                hex(plaintext));
    }

    private static KeyCipher cipher(String ringJson) {
        return new KeyCipher(MasterKeyRing.parse(ringJson), RANDOM);
    }

    private static String ring(int activeVersion, int version, String... keys) {
        StringBuilder keysJson = new StringBuilder("{");
        for (int i = 0; i < keys.length; i++) {
            if (i > 0) {
                keysJson.append(',');
            }
            keysJson.append('"').append(version + i).append("\":\"").append(keys[i]).append('"');
        }
        keysJson.append('}');
        return "{\"active_version\":" + activeVersion + ",\"keys\":" + keysJson + "}";
    }

    private static byte[] plaintext() {
        byte[] plaintext = new byte[256];
        Arrays.fill(plaintext, (byte) 0x5A);
        return plaintext;
    }

    private static String base64Key(byte fill) {
        byte[] key = new byte[MASTER_KEY_SIZE];
        Arrays.fill(key, fill);
        return base64(key);
    }

    private static String base64(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }

    private static String hex(byte[] value) {
        StringBuilder result = new StringBuilder(value.length * 2);
        for (byte b : value) {
            result.append("%02x".formatted(b));
        }
        return result.toString();
    }

    private static String throwableText(Throwable throwable) {
        StringBuilder result = new StringBuilder();
        for (Throwable current = throwable; current != null; current = current.getCause()) {
            result.append(current).append('\n');
        }
        return result.toString();
    }

    private static void assertSafe(String text, String... secrets) {
        for (String secret : secrets) {
            assertFalse(text.contains(secret),
                    () -> "secret leaked into: " + text);
        }
    }

    private static final class CapturingHandler extends Handler implements AutoCloseable {

        private final StringBuilder messages = new StringBuilder();

        private CapturingHandler() {
            setLevel(Level.ALL);
        }

        @Override
        public void publish(LogRecord record) {
            messages.append(record.getLevel())
                    .append(' ')
                    .append(record.getLoggerName())
                    .append(' ')
                    .append(record.getMessage())
                    .append('\n');

            if (record.getThrown() != null) {
                messages.append(throwableText(record.getThrown())).append('\n');
            }
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }

        private String text() {
            return messages.toString();
        }
    }
}

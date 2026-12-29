package ru.zeker.keymaster.admin.session;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.key.EncryptedKey;
import ru.zeker.keymaster.service.key.KeyCipher;
import ru.zeker.keymaster.util.Secrets;

import java.io.IOException;
import java.util.Objects;
import java.util.Set;

@ApplicationScoped
public class AdminSessionCipher {

    private static final String AAD_PREFIX = "keymaster:admin-session:";

    private final KeyCipher cipher;
    private final ObjectMapper objectMapper;

    public AdminSessionCipher(KeyCipher cipher, ObjectMapper objectMapper) {
        this.cipher = cipher;
        this.objectMapper = objectMapper;
    }

    public int activeVersion() {
        return cipher.activeVersion();
    }

    public Set<Integer> versions() {
        return cipher.versions();
    }

    public EncryptedSecrets encrypt(String sessionIdHash, AdminSessionSecrets secrets) {
        Objects.requireNonNull(sessionIdHash, "sessionIdHash");
        Objects.requireNonNull(secrets, "secrets");

        byte[] plaintext;
        try {
            plaintext = objectMapper.writeValueAsBytes(secrets);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Admin session secrets could not be serialized", e);
        }

        try {
            int version = cipher.activeVersion();
            EncryptedKey encrypted = cipher.encrypt(plaintext, aad(sessionIdHash));
            return new EncryptedSecrets(encrypted.ciphertext(), encrypted.nonce(), version);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    public EncryptedSecrets reencrypt(
            String sessionIdHash,
            byte[] ciphertext,
            byte[] nonce,
            int masterKeyVersion
    ) {
        Objects.requireNonNull(sessionIdHash, "sessionIdHash");
        Objects.requireNonNull(ciphertext, "ciphertext");
        Objects.requireNonNull(nonce, "nonce");

        byte[] plaintext = cipher.decrypt(
                new EncryptedKey(ciphertext, nonce),
                aad(sessionIdHash),
                masterKeyVersion
        );
        try {
            int version = cipher.activeVersion();
            EncryptedKey encrypted = cipher.encrypt(plaintext, aad(sessionIdHash));
            return new EncryptedSecrets(encrypted.ciphertext(), encrypted.nonce(), version);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    public AdminSessionSecrets decrypt(
            String sessionIdHash,
            byte[] ciphertext,
            byte[] nonce,
            int masterKeyVersion
    ) {
        Objects.requireNonNull(sessionIdHash, "sessionIdHash");

        byte[] plaintext = cipher.decrypt(
                new EncryptedKey(ciphertext, nonce),
                aad(sessionIdHash),
                masterKeyVersion
        );
        try {
            AdminSessionSecrets secrets = objectMapper.readValue(plaintext, AdminSessionSecrets.class);
            if (secrets == null
                    || secrets.accessToken() == null
                    || secrets.refreshToken() == null
                    || secrets.csrfToken() == null) {
                throw new IllegalStateException("Admin session secrets are incomplete");
            }
            return secrets;
        } catch (IOException e) {
            throw new IllegalStateException("Admin session secrets could not be deserialized", e);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    private static String aad(String sessionIdHash) {
        return AAD_PREFIX + sessionIdHash;
    }

    public record EncryptedSecrets(byte[] ciphertext, byte[] nonce, int masterKeyVersion) {
        public EncryptedSecrets {
            ciphertext = ciphertext.clone();
            nonce = nonce.clone();
        }

        @Override
        public byte[] ciphertext() {
            return ciphertext.clone();
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }
    }
}

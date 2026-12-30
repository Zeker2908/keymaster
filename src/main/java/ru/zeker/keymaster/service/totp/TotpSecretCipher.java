package ru.zeker.keymaster.service.totp;

import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.key.EncryptedKey;
import ru.zeker.keymaster.service.key.KeyCipher;
import ru.zeker.keymaster.util.Secrets;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

@ApplicationScoped
public class TotpSecretCipher {

    private static final String AAD_PREFIX = "keymaster:totp:";
    private static final int MAX_SECRET_LENGTH = 128;

    private final KeyCipher cipher;

    public TotpSecretCipher(KeyCipher cipher) {
        this.cipher = cipher;
    }

    public int activeVersion() {
        return cipher.activeVersion();
    }

    public Set<Integer> versions() {
        return cipher.versions();
    }

    public EncryptedSecret encrypt(UUID principalId, String secret) {
        Objects.requireNonNull(principalId, "principalId");
        Objects.requireNonNull(secret, "secret");

        byte[] plaintext = secret.getBytes(StandardCharsets.US_ASCII);
        try {
            int version = cipher.activeVersion();
            EncryptedKey encrypted = cipher.encrypt(plaintext, aad(principalId));
            return new EncryptedSecret(encrypted.ciphertext(), encrypted.nonce(), version);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    public EncryptedSecret reencrypt(
            UUID principalId,
            byte[] ciphertext,
            byte[] nonce,
            int masterKeyVersion
    ) {
        Objects.requireNonNull(principalId, "principalId");
        Objects.requireNonNull(ciphertext, "ciphertext");
        Objects.requireNonNull(nonce, "nonce");

        byte[] plaintext = cipher.decrypt(
                new EncryptedKey(ciphertext, nonce),
                aad(principalId),
                masterKeyVersion
        );
        try {
            int version = cipher.activeVersion();
            EncryptedKey encrypted = cipher.encrypt(plaintext, aad(principalId));
            return new EncryptedSecret(encrypted.ciphertext(), encrypted.nonce(), version);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    public String decrypt(
            UUID principalId,
            byte[] ciphertext,
            byte[] nonce,
            int masterKeyVersion
    ) {
        Objects.requireNonNull(principalId, "principalId");

        byte[] plaintext = cipher.decrypt(
                new EncryptedKey(ciphertext, nonce),
                aad(principalId),
                masterKeyVersion
        );
        try {
            if (plaintext.length == 0 || plaintext.length > MAX_SECRET_LENGTH) {
                throw new IllegalStateException("TOTP secret has an invalid length");
            }
            return new String(plaintext, StandardCharsets.US_ASCII);
        } finally {
            Secrets.wipe(plaintext);
        }
    }

    private static String aad(UUID principalId) {
        return AAD_PREFIX + principalId;
    }

    public record EncryptedSecret(byte[] ciphertext, byte[] nonce, int masterKeyVersion) {
        public EncryptedSecret {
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

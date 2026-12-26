package ru.zeker.keymaster.service.key;

import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.key.EncryptedKey;
import ru.zeker.keymaster.exception.KeyDecryptionException;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Objects;
import java.util.Set;

@ApplicationScoped
public final class KeyCipher {

    private static final String ALGORITHM = "AES/GCM/NoPadding";

    private static final int NONCE_SIZE = 12;
    private static final int TAG_SIZE = 128;

    private final MasterKeyRing keyRing;
    private final SecureRandom secureRandom;

    public KeyCipher(MasterKeyRing keyRing, SecureRandom secureRandom) {
        this.keyRing = Objects.requireNonNull(keyRing, "keyRing");
        this.secureRandom = secureRandom;
    }

    public int activeVersion() {
        return keyRing.activeVersion();
    }

    public Set<Integer> versions() {
        return keyRing.versions();
    }

    public boolean hasVersion(int version) {
        return keyRing.hasVersion(version);
    }

    public EncryptedKey encrypt(byte[] plaintext, String kid) {
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(kid, "kid");

        int version = keyRing.activeVersion();
        SecretKeySpec key = keyRing.key(version);
        if (key == null) {
            throw new IllegalStateException("Active master key version is not configured");
        }

        return encrypt(plaintext, kid, key);
    }

    public byte[] decrypt(EncryptedKey encryptedKey, String kid, int masterKeyVersion) {
        Objects.requireNonNull(encryptedKey, "encryptedKey");
        Objects.requireNonNull(kid, "kid");

        SecretKeySpec key = keyRing.key(masterKeyVersion);
        if (key == null) {
            throw new KeyDecryptionException(
                    "Master key version " + masterKeyVersion + " is not configured");
        }

        return decrypt(encryptedKey, kid, key);
    }

    private EncryptedKey encrypt(byte[] plaintext, String kid, SecretKeySpec key) {
        byte[] nonce = new byte[NONCE_SIZE];
        secureRandom.nextBytes(nonce);

        try {
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec parameters = new GCMParameterSpec(TAG_SIZE, nonce);

            cipher.init(Cipher.ENCRYPT_MODE, key, parameters);
            cipher.updateAAD(kid.getBytes(StandardCharsets.UTF_8));

            byte[] ciphertext = cipher.doFinal(plaintext);

            return new EncryptedKey(ciphertext, nonce);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Key encryption failed");
        }
    }

    private byte[] decrypt(EncryptedKey encryptedKey, String kid, SecretKeySpec key) {
        try {
            byte[] nonce = encryptedKey.nonce();

            if (nonce.length != NONCE_SIZE) {
                throw new GeneralSecurityException();
            }

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            GCMParameterSpec parameters = new GCMParameterSpec(TAG_SIZE, nonce);

            cipher.init(Cipher.DECRYPT_MODE, key, parameters);
            cipher.updateAAD(kid.getBytes(StandardCharsets.UTF_8));

            return cipher.doFinal(encryptedKey.ciphertext());
        } catch (Exception e) {
            throw new KeyDecryptionException(e);
        }
    }
}

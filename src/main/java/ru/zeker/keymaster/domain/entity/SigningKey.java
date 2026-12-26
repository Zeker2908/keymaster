package ru.zeker.keymaster.domain.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Embedded;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import org.hibernate.annotations.CreationTimestamp;
import ru.zeker.keymaster.domain.Algorithm;
import ru.zeker.keymaster.domain.key.EncryptedKey;
import ru.zeker.keymaster.domain.key.KeyTimeline;
import ru.zeker.keymaster.exception.KeyDecryptionException;

import java.time.Instant;

@Getter
@Builder
@ToString
@AllArgsConstructor
@NoArgsConstructor
@Entity
@Table(name = "signing_key")
public class SigningKey extends AbstractEntity {

    public static final String KEY_SCHEDULE_EXCL = "signing_key_single_signer";

    @Id
    @Column(nullable = false, updatable = false)
    private String kid;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Algorithm alg;

    @Column(name = "public_key", nullable = false)
    private byte[] publicKey;

    @ToString.Exclude
    @Getter(AccessLevel.NONE)
    @Column(name = "private_key_enc")
    private byte[] privateKeyEnc;

    @ToString.Exclude
    @Getter(AccessLevel.NONE)
    @Column
    private byte[] nonce;

    @Column(name = "master_key_version", nullable = false)
    private int masterKeyVersion;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Embedded
    private KeyTimeline timeline;

    public EncryptedKey encryptedKey() {
        if (privateKeyEnc == null || nonce == null) {
            throw new KeyDecryptionException("Private key material is not available");
        }
        return new EncryptedKey(privateKeyEnc.clone(), nonce.clone());
    }

    public boolean hasPrivateKey() {
        return privateKeyEnc != null && nonce != null;
    }

    public void reencrypt(EncryptedKey encryptedKey, int masterKeyVersion) {
        if (masterKeyVersion <= 0) {
            throw new IllegalArgumentException("masterKeyVersion must be positive");
        }
        this.privateKeyEnc = encryptedKey.ciphertext();
        this.nonce = encryptedKey.nonce();
        this.masterKeyVersion = masterKeyVersion;
    }

    @Override
    protected Object getId() {
        return kid;
    }
}

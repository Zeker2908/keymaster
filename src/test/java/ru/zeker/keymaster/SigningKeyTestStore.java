package ru.zeker.keymaster;

import io.vertx.core.buffer.Buffer;
import io.vertx.mutiny.sqlclient.Pool;
import io.vertx.mutiny.sqlclient.Row;
import io.vertx.mutiny.sqlclient.Tuple;

import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;

public final class SigningKeyTestStore {

    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private SigningKeyTestStore() {
    }

    public static List<StoredKey> loadAll(Pool pool) {
        return pool.query("""
                        SELECT kid, alg, public_key, private_key_enc, nonce, master_key_version,
                               created_at, publish_at, activate_at, retire_at, remove_at, revoked_at
                        FROM keymaster.signing_key
                        ORDER BY kid
                        """)
                .execute()
                .map(rows -> {
                    List<StoredKey> keys = new ArrayList<>();

                    rows.forEach(row -> keys.add(toStoredKey(row)));

                    return keys;
                })
                .await().atMost(TIMEOUT);
    }

    public static StoredKey load(Pool pool, String kid) {
        return pool.preparedQuery("""
                        SELECT kid, alg, public_key, private_key_enc, nonce, master_key_version,
                               created_at, publish_at, activate_at, retire_at, remove_at, revoked_at
                        FROM keymaster.signing_key
                        WHERE kid = $1
                        """)
                .execute(Tuple.of(kid))
                .map(rows -> toStoredKey(rows.iterator().next()))
                .await().atMost(TIMEOUT);
    }

    public static void deleteAll(Pool pool) {
        pool.query("DELETE FROM keymaster.signing_key")
                .execute()
                .await().atMost(TIMEOUT);
    }

    public static void delete(Pool pool, String kid) {
        pool.preparedQuery("DELETE FROM keymaster.signing_key WHERE kid = $1")
                .execute(Tuple.of(kid))
                .await().atMost(TIMEOUT);
    }

    public static void insert(Pool pool, StoredKey key) {
        pool.preparedQuery("""
                        INSERT INTO keymaster.signing_key (
                            kid, alg, public_key, private_key_enc, nonce, master_key_version,
                            created_at, publish_at, activate_at, retire_at, remove_at, revoked_at
                        )
                        VALUES (
                            $1, $2, $3::bytea, $4::bytea, $5::bytea, $6,
                            $7::timestamptz, $8::timestamptz, $9::timestamptz,
                            $10::timestamptz, $11::timestamptz, $12::timestamptz
                        )
                        """)
                .execute(Tuple.from(new Object[]{
                        key.kid(),
                        key.alg(),
                        Buffer.buffer(key.publicKey()),
                        key.privateKeyEnc() == null ? null : Buffer.buffer(key.privateKeyEnc()),
                        key.nonce() == null ? null : Buffer.buffer(key.nonce()),
                        key.masterKeyVersion(),
                        key.createdAt(),
                        key.publishAt(),
                        key.activateAt(),
                        key.retireAt(),
                        key.removeAt(),
                        key.revokedAt()
                }))
                .await().atMost(TIMEOUT);
    }

    private static StoredKey toStoredKey(Row row) {
        return new StoredKey(
                row.getString("kid"),
                row.getString("alg"),
                row.getBuffer("public_key").getBytes(),
                bytes(row.getBuffer("private_key_enc")),
                bytes(row.getBuffer("nonce")),
                row.getInteger("master_key_version"),
                row.getOffsetDateTime("created_at"),
                row.getOffsetDateTime("publish_at"),
                row.getOffsetDateTime("activate_at"),
                row.getOffsetDateTime("retire_at"),
                row.getOffsetDateTime("remove_at"),
                row.getOffsetDateTime("revoked_at")
        );
    }

    private static byte[] bytes(io.vertx.mutiny.core.buffer.Buffer buffer) {
        return buffer == null ? null : buffer.getBytes();
    }

    public record StoredKey(
            String kid,
            String alg,
            byte[] publicKey,
            byte[] privateKeyEnc,
            byte[] nonce,
            int masterKeyVersion,
            OffsetDateTime createdAt,
            OffsetDateTime publishAt,
            OffsetDateTime activateAt,
            OffsetDateTime retireAt,
            OffsetDateTime removeAt,
            OffsetDateTime revokedAt
    ) {
    }
}

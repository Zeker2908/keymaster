package ru.zeker.keymaster.service.key;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import ru.zeker.keymaster.config.KeysConfig;
import ru.zeker.keymaster.util.Secrets;

import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;
import java.util.Set;

@ApplicationScoped
public class MasterKeyRing {

    private static final int KEY_SIZE = 32;
    private static final String KEY_ALGORITHM = "AES";

    private final int activeVersion;
    private final Map<Integer, SecretKeySpec> keys;

    @Inject
    public MasterKeyRing(KeysConfig config, ObjectMapper mapper) {
        this(config.masterKeys(), mapper);
    }

    MasterKeyRing(String json, ObjectMapper mapper) {
        ParsedKeyRing parsed = parse(json, mapper);
        this.activeVersion = parsed.activeVersion();
        this.keys = Collections.unmodifiableMap(parsed.keys());
    }

    public static MasterKeyRing parse(String json) {
        return new MasterKeyRing(json, new ObjectMapper());
    }

    public int activeVersion() {
        return activeVersion;
    }

    public Set<Integer> versions() {
        return Collections.unmodifiableSet(new TreeSet<>(keys.keySet()));
    }

    public boolean hasVersion(int version) {
        return keys.containsKey(version);
    }

    SecretKeySpec key(int version) {
        return keys.get(version);
    }

    @Override
    public String toString() {
        return "MasterKeyRing{activeVersion=" + activeVersion + ", versions=" + versions() + '}';
    }

    private static ParsedKeyRing parse(String json, ObjectMapper mapper) {
        if (json == null || json.isBlank()) {
            throw new IllegalStateException("Master key ring must be configured as JSON");
        }

        JsonNode root;
        try {
            ObjectMapper strictMapper = mapper.copy()
                    .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
            root = strictMapper.readTree(json);
        } catch (Exception e) {
            throw new IllegalStateException("Master key ring must be valid JSON");
        }

        if (root == null || !root.isObject()) {
            throw new IllegalStateException("Master key ring must be a JSON object");
        }

        JsonNode activeNode = root.get("active_version");
        if (activeNode == null || !activeNode.isIntegralNumber() || !activeNode.canConvertToInt()) {
            throw new IllegalStateException("Master key ring active_version must be a positive integer");
        }

        int activeVersion = activeNode.intValue();
        if (activeVersion <= 0) {
            throw new IllegalStateException("Master key ring active_version must be a positive integer");
        }

        JsonNode keysNode = root.get("keys");
        if (keysNode == null || !keysNode.isObject() || keysNode.isEmpty()) {
            throw new IllegalStateException("Master key ring keys must be a non-empty object");
        }

        Map<Integer, SecretKeySpec> keys = new LinkedHashMap<>();
        var fields = keysNode.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> field = fields.next();
            int version = parseVersion(field.getKey());
            if (keys.containsKey(version)) {
                throw new IllegalStateException("Duplicate master key version " + version);
            }
            JsonNode value = field.getValue();

            if (value == null || !value.isTextual() || value.asText().isBlank()) {
                throw new IllegalStateException(
                        "Master key version " + version + " must be a Base64-encoded 32-byte key");
            }

            byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(value.asText());
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException(
                        "Master key version " + version + " must be valid Base64");
            }

            if (decoded.length != KEY_SIZE) {
                Secrets.wipe(decoded);
                throw new IllegalStateException(
                        "Master key version " + version + " must be 32 bytes");
            }

            try {
                keys.put(version, new SecretKeySpec(decoded, KEY_ALGORITHM));
            } finally {
                Secrets.wipe(decoded);
            }
        }

        if (!keys.containsKey(activeVersion)) {
            throw new IllegalStateException(
                    "Active master key version " + activeVersion + " is not present in keys");
        }

        return new ParsedKeyRing(activeVersion, keys);
    }

    private static int parseVersion(String raw) {
        int version;
        try {
            version = Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            throw new IllegalStateException("Master key version must be a positive integer");
        }
        if (version <= 0) {
            throw new IllegalStateException("Master key version must be a positive integer");
        }
        return version;
    }

    private record ParsedKeyRing(int activeVersion, Map<Integer, SecretKeySpec> keys) {
    }
}

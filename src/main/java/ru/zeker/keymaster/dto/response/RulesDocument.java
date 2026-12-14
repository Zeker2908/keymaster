package ru.zeker.keymaster.dto.response;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Документ правил ровно в формате гейтвея.
 */
@RegisterForReflection
@Schema(description = "Набор RBAC-правил для гейтвея")
public record RulesDocument(
        @JsonProperty("public")
        @Schema(description = "Публичные правила")
        List<GatewayRule> publicRules,

        @Schema(description = "Правила по ролям")
        Map<String, List<GatewayRule>> rules
) {

    public RulesDocument {
        publicRules = publicRules == null ? List.of() : List.copyOf(publicRules);
        rules = rules == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(rules));
    }
}

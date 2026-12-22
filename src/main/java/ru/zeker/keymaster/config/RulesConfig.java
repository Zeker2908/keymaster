package ru.zeker.keymaster.config;

import io.smallrye.config.ConfigMapping;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import ru.zeker.keymaster.domain.rules.RuleLimits;
import ru.zeker.keymaster.domain.rules.RulePolicy;

import java.util.Arrays;
import java.util.List;

@ConfigMapping(prefix = "keymaster.rules")
public interface RulesConfig {

    @Positive
    int maxRoles();

    @Positive
    int maxRulesPerRole();

    @Positive
    int maxPublicRules();

    @Positive
    int maxTotalRules();

    @Positive
    @Max(256)
    int maxPathLength();

    @NotBlank
    String protectedAdminPrefixes();

    default RuleLimits limits() {
        return new RuleLimits(maxRoles(), maxRulesPerRole(), maxPublicRules(), maxTotalRules(), maxPathLength());
    }

    default RulePolicy policy() {
        return new RulePolicy(split(protectedAdminPrefixes()));
    }

    private static List<String> split(String value) {
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(part -> !part.isEmpty())
                .toList();
    }
}

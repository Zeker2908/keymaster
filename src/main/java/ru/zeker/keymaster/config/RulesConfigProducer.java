package ru.zeker.keymaster.config;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Singleton;
import ru.zeker.keymaster.domain.rules.RuleLimits;
import ru.zeker.keymaster.domain.rules.RulePolicy;

@ApplicationScoped
public class RulesConfigProducer {

    @Produces
    @Singleton
    public RuleLimits ruleLimits(RulesConfig config) {
        return config.limits();
    }

    @Produces
    @Singleton
    public RulePolicy rulePolicy(RulesConfig config) {
        return config.policy();
    }
}

package ru.zeker.keymaster.resource;

import io.quarkus.test.junit.QuarkusTestProfile;

import java.util.Map;

public class UserCreationMinuteLimitTestProfile implements QuarkusTestProfile {

    @Override
    public Map<String, String> getConfigOverrides() {
        return Map.of(
                "keymaster.admin.user-creation-limit.minute-limit.max-attempts", "3",
                "keymaster.admin.user-creation-limit.minute-limit.window", "PT1M",
                "keymaster.admin.user-creation-limit.daily-limit.max-attempts", "1000",
                "keymaster.admin.user-creation-limit.daily-limit.window", "P1D"
        );
    }
}

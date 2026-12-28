package ru.zeker.keymaster.admin;

import io.quarkus.test.junit.QuarkusTestProfile;

import java.util.Map;

public class AdminUiTestProfile implements QuarkusTestProfile {

    public static final int PORT = 18083;
    public static final String HOST = "127.0.0.1";
    public static final String ORIGIN = "http://" + HOST + ":" + PORT;
    public static final String COOKIE_NAME = "__Host-km_admin";
    public static final String ADMIN_LOGIN = "bootstrap-admin";
    public static final String ADMIN_PASSWORD = "StrongBootstrapPassword123!";

    @Override
    public Map<String, String> getConfigOverrides() {
        return Map.of(
                "keymaster.admin-ui.enabled", "true",
                "keymaster.admin-ui.host", HOST,
                "keymaster.admin-ui.port", Integer.toString(PORT),
                "keymaster.admin-ui.max-sessions", "200",
                "keymaster.admin-ui.cleanup-interval", "PT1H",
                "keymaster.admin-ui.access-refresh-leeway", "PT4S",
                "keymaster.keys.max-access-ttl", "PT10S",
                "keymaster.bootstrap.admin.enabled", "true",
                "keymaster.bootstrap.admin.login", ADMIN_LOGIN,
                "keymaster.bootstrap.admin.password", ADMIN_PASSWORD
        );
    }
}

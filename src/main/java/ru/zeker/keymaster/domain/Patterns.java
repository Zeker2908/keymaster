package ru.zeker.keymaster.domain;

public final class Patterns {

    public static final String UUID = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$";
    public static final String ROLE_NAME = "^[a-z0-9][a-z0-9._-]{0,63}$";
    public static final String SERVICE_NAME = "^[a-z][a-z0-9-]{0,62}$";
    public static final String LOGIN = "^[a-z0-9._-]+$";
    public static final int LOGIN_MIN_LENGTH = 3;
    public static final int LOGIN_MAX_LENGTH = 64;
    public static final String REFRESH_TOKEN = "^[A-Za-z0-9_-]{43}$";
    public static final String SIGNING_KEY_ID = "^[A-Za-z0-9_-]{43}$";

    public static final String TIME_FORMAT = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    private Patterns() {
    }
}

package ru.zeker.keymaster.admin.session;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public class AdminAuthenticationException extends RuntimeException {

    public AdminAuthenticationException(String message) {
        super(message);
    }
}

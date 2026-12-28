package ru.zeker.keymaster.admin.session;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public class AdminSessionLimitException extends RuntimeException {

    public AdminSessionLimitException() {
        super("Admin session limit reached");
    }
}

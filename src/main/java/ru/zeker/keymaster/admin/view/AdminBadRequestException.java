package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public class AdminBadRequestException extends RuntimeException {

    public AdminBadRequestException(String message) {
        super(message);
    }
}

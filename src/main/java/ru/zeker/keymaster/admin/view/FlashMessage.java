package ru.zeker.keymaster.admin.view;

import io.quarkus.runtime.annotations.RegisterForReflection;

@RegisterForReflection
public record FlashMessage(String type, String message) {

    public static FlashMessage success(String message) {
        return new FlashMessage("success", message);
    }

    public static FlashMessage error(String message) {
        return new FlashMessage("error", message);
    }
}

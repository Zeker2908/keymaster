package ru.zeker.keymaster;

import java.util.UUID;

/**
 * Генерирует валидные по политике пароли для тестов, чтобы не хранить
 * учётные данные в исходниках.
 */
public final class TestPasswords {

    private TestPasswords() {
    }

    public static String strong() {
        return String.join("-", "T", UUID.randomUUID().toString().replace("-", ""), "Aa1");
    }
}

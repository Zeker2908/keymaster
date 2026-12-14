package ru.zeker.keymaster.repository;

import io.smallrye.mutiny.Uni;
import ru.zeker.keymaster.util.ExceptionTranslator;

public final class PersistenceErrors {

    private PersistenceErrors() {
    }

    public static <T> Uni<T> translate(Uni<T> source) {
        return source.onFailure().transform(ExceptionTranslator::translate);
    }
}

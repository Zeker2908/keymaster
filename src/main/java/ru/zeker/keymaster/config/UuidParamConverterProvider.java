package ru.zeker.keymaster.config;

import jakarta.annotation.Priority;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.ext.ParamConverter;
import jakarta.ws.rs.ext.ParamConverterProvider;
import jakarta.ws.rs.ext.Provider;

import java.lang.annotation.Annotation;
import java.lang.reflect.Type;
import java.util.UUID;

@Provider
@Priority(Priorities.USER)
public class UuidParamConverterProvider implements ParamConverterProvider {

    private static final ParamConverter<UUID> CONVERTER = new ParamConverter<>() {
        @Override
        public UUID fromString(String value) {
            try {
                return UUID.fromString(value);
            } catch (IllegalArgumentException e) {
                throw new BadRequestException("Invalid UUID", e);
            }
        }

        @Override
        public String toString(UUID value) {
            return value.toString();
        }
    };

    @Override
    public <T> ParamConverter<T> getConverter(
            Class<T> rawType,
            Type genericType,
            Annotation[] annotations) {
        if (rawType != UUID.class) {
            return null;
        }

        @SuppressWarnings("unchecked")
        ParamConverter<T> converter = (ParamConverter<T>) CONVERTER;
        return converter;
    }
}

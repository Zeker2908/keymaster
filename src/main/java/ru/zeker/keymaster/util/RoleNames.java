package ru.zeker.keymaster.util;

import org.apache.commons.lang3.StringUtils;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Нормализация имён ролей из запросов и конфигурации.
 */
public final class RoleNames {

    private RoleNames() {
    }

    public static List<String> parseHeader(String header) {
        if (StringUtils.isBlank(header)) {
            return List.of();
        }

        return Arrays.stream(header.split(",", -1))
                .map(String::trim)
                .filter(StringUtils::isNotEmpty)
                .toList();
    }

    public static List<String> normalize(Collection<String> names) {
        if (names == null) {
            return List.of();
        }

        return names.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(StringUtils::isNotEmpty)
                .distinct()
                .toList();
    }
}

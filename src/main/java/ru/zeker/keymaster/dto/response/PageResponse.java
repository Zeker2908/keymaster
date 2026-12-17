package ru.zeker.keymaster.dto.response;

import io.quarkus.runtime.annotations.RegisterForReflection;
import org.eclipse.microprofile.openapi.annotations.media.Schema;

import java.util.List;

@RegisterForReflection
@Schema(description = "Страница результатов")
public record PageResponse<T>(
        @Schema(description = "Элементы текущей страницы")
        List<T> content,

        @Schema(description = "Номер страницы, начиная с 0", example = "0")
        int page,

        @Schema(description = "Размер страницы", example = "20")
        int size,

        @Schema(description = "Всего элементов", example = "42")
        long totalElements,

        @Schema(description = "Всего страниц", example = "3")
        int totalPages
) {
}

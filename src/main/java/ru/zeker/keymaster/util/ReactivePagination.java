package ru.zeker.keymaster.util;

import io.quarkus.hibernate.reactive.panache.PanacheQuery;
import io.quarkus.panache.common.Page;
import io.smallrye.mutiny.Uni;
import ru.zeker.keymaster.dto.response.PageResponse;

public final class ReactivePagination {

    private ReactivePagination() {
    }

    public static <T> Uni<PageResponse<T>> paginate(
            PanacheQuery<T> query,
            int page,
            int size
    ) {
        query.page(Page.of(page, size));

        return query.list()
                .chain(items -> query.count()
                        .map(totalElements -> new PageResponse<>(
                                items,
                                page,
                                size,
                                totalElements,
                                (int) Math.ceil((double) totalElements / size)
                        )));
    }
}

package ru.zeker.keymaster.resource.filter;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.ext.Provider;
import ru.zeker.keymaster.annotation.NoStore;
import ru.zeker.keymaster.domain.Consts;

/**
 * Выставляет {@code Cache-Control: no-store} на все ответы ресурсов с {@link NoStore},
 * включая ответы, сформированные мапперами исключений.
 */
@Provider
@NoStore
public class NoStoreFilter implements ContainerResponseFilter {

    @Override
    public void filter(ContainerRequestContext requestContext, ContainerResponseContext responseContext) {
        responseContext.getHeaders().putSingle(HttpHeaders.CACHE_CONTROL, Consts.NO_STORE);
    }
}

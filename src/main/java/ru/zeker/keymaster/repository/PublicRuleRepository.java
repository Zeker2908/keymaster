package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheQuery;
import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.PublicRule;
import ru.zeker.keymaster.dto.response.PageResponse;
import ru.zeker.keymaster.util.ReactivePagination;

import java.util.List;
import java.util.UUID;

@ApplicationScoped
public class PublicRuleRepository implements PanacheRepositoryBase<PublicRule, UUID> {

    public Uni<PublicRule> create(PublicRule rule) {
        return PersistenceErrors.translate(persistAndFlush(rule));
    }

    public Uni<List<PublicRule>> findAllOrdered() {
        return find("order by service, path, method").list();
    }

    public Uni<PageResponse<PublicRule>> findAllOrdered(String service, int page, int size) {
        PanacheQuery<PublicRule> query = service == null
                ? find("order by service, path, method")
                : find("service = ?1 order by path, method", service);
        return ReactivePagination.paginate(query, page, size);
    }

    public Uni<List<String>> findDistinctServices() {
        return find("select distinct pr.service from PublicRule pr order by pr.service")
                .project(String.class)
                .list();
    }

    public Uni<Long> removeById(UUID id) {
        return delete("id = ?1", id);
    }
}

package ru.zeker.keymaster.repository;

import io.quarkus.hibernate.reactive.panache.PanacheRepositoryBase;
import io.smallrye.mutiny.Uni;
import jakarta.enterprise.context.ApplicationScoped;
import ru.zeker.keymaster.domain.entity.PublicRule;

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

    public Uni<List<PublicRule>> findAllOrdered(String service) {
        if (service == null) {
            return findAllOrdered();
        }
        return find("service = ?1 order by path, method", service).list();
    }

    public Uni<Long> removeById(UUID id) {
        return delete("id = ?1", id);
    }
}

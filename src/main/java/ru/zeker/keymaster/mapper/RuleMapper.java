package ru.zeker.keymaster.mapper;

import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import ru.zeker.keymaster.domain.entity.PublicRule;
import ru.zeker.keymaster.domain.entity.Role;
import ru.zeker.keymaster.domain.entity.RoleRule;
import ru.zeker.keymaster.domain.rules.PathPattern;
import ru.zeker.keymaster.domain.rules.RoleRules;
import ru.zeker.keymaster.domain.rules.RuleEndpoint;
import ru.zeker.keymaster.domain.rules.RuleMethod;
import ru.zeker.keymaster.domain.rules.ServiceName;
import ru.zeker.keymaster.dto.response.GatewayRule;
import ru.zeker.keymaster.dto.response.RuleResponse;
import ru.zeker.keymaster.dto.response.RulesDocument;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Mapper
public interface RuleMapper {

    RuleResponse toResponse(RoleRule rule);

    RuleResponse toResponse(PublicRule rule);

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "createdAt", ignore = true)
    @Mapping(target = "role", source = "role")
    @Mapping(target = "method", source = "endpoint.method")
    @Mapping(target = "path", source = "endpoint.path")
    @Mapping(target = "service", source = "endpoint.service")
    @Mapping(target = "system", constant = "false")
    RoleRule toEntity(Role role, RuleEndpoint endpoint);

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "createdAt", ignore = true)
    @Mapping(target = "method", source = "endpoint.method")
    @Mapping(target = "path", source = "endpoint.path")
    @Mapping(target = "service", source = "endpoint.service")
    @Mapping(target = "system", constant = "false")
    PublicRule toEntity(RuleEndpoint endpoint);

    default String map(RuleMethod method) {
        return method.value();
    }

    default String map(PathPattern path) {
        return path.value();
    }

    default String map(ServiceName service) {
        return service.value();
    }

    default GatewayRule toGatewayRule(RuleEndpoint endpoint) {
        return new GatewayRule(
                endpoint.method().value(),
                endpoint.path().value()
        );
    }

    default RulesDocument toDocument(List<RoleRules> roleRules, List<RuleEndpoint> publicRules) {
        Map<String, List<GatewayRule>> roles = new LinkedHashMap<>();

        for (RoleRules role : roleRules) {
            roles.put(role.role(), role.rules().stream()
                    .map(this::toGatewayRule)
                    .toList());
        }

        List<GatewayRule> publicEndpoints = publicRules.stream()
                .map(this::toGatewayRule)
                .toList();

        return new RulesDocument(publicEndpoints, roles);
    }
}

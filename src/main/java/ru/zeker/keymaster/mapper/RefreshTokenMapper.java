package ru.zeker.keymaster.mapper;

import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import ru.zeker.keymaster.domain.entity.Principal;
import ru.zeker.keymaster.domain.entity.RefreshToken;
import ru.zeker.keymaster.domain.jwt.RefreshTimeline;

import java.util.UUID;

@Mapper
public interface RefreshTokenMapper {

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "principal", expression = "java(toPrincipal(principalId))")
    @Mapping(target = "usedAt", ignore = true)
    @Mapping(target = "revokedAt", ignore = true)
    @Mapping(target = "revokedReason", ignore = true)
    @Mapping(target = "sessionId", expression = "java(java.util.UUID.randomUUID())")
    RefreshToken toEntity(byte[] tokenHash, UUID principalId, RefreshTimeline timeline);

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "principal", source = "previous.principal")
    @Mapping(target = "sessionId", source = "previous.sessionId")
    @Mapping(target = "tokenHash", source = "tokenHash")
    @Mapping(target = "timeline", source = "timeline")
    @Mapping(target = "usedAt", ignore = true)
    @Mapping(target = "revokedAt", ignore = true)
    @Mapping(target = "revokedReason", ignore = true)
    RefreshToken toNextEntity(RefreshToken previous, byte[] tokenHash, RefreshTimeline timeline);

    default Principal toPrincipal(UUID principalId) {
        Principal principal = new Principal();
        principal.setId(principalId);
        return principal;
    }
}

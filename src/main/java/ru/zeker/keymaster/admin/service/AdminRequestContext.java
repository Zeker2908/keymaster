package ru.zeker.keymaster.admin.service;

import ru.zeker.keymaster.admin.session.AdminSession;
import ru.zeker.keymaster.domain.context.Actor;

public record AdminRequestContext(AdminSession session, Actor actor) {
}

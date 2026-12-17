package ru.zeker.keymaster.service;

import ru.zeker.keymaster.dto.response.RulesDocument;

public record RulesSnapshot(RulesDocument document, long version) {
}

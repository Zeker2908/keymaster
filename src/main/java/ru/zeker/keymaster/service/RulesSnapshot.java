package ru.zeker.keymaster.service;

import ru.zeker.keymaster.dto.response.RulesDocument;

/**
 * Согласованный снимок правил и его версия для ETag.
 */
public record RulesSnapshot(RulesDocument document, long version) {
}

package ru.zeker.keymaster.util;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EntityTagTest {

    private static final byte[] DOCUMENT = "{\"rules\":{\"admin\":[]}}".getBytes(StandardCharsets.UTF_8);

    @Test
    void sameBodyProducesSameEtag() {
        assertEquals(EntityTag.of(DOCUMENT), EntityTag.of(DOCUMENT.clone()));
    }

    @Test
    void differentBodyProducesDifferentEtag() {
        byte[] other = "{\"rules\":{\"admin\":[{\"method\":\"GET\",\"path\":\"/a\"}]}}"
                .getBytes(StandardCharsets.UTF_8);

        assertNotEquals(EntityTag.of(DOCUMENT), EntityTag.of(other));
    }

    @Test
    void etagIsQuotedHex() {
        assertTrue(EntityTag.of(DOCUMENT).matches("\"[0-9a-f]{32}\""),
                "ETag должен быть в кавычках и состоять из hex");
    }

    @Test
    void matchesExactValue() {
        assertTrue(EntityTag.matches("\"abc\"", "\"abc\""));
    }

    @Test
    void matchesWeakValue() {
        assertTrue(EntityTag.matches("\"abc\"", "W/\"abc\""));
    }

    @Test
    void matchesAnyValueInList() {
        assertTrue(EntityTag.matches("\"abc\"", "\"nope\", \"abc\""));
        assertTrue(EntityTag.matches("\"abc\"", "\"nope\",W/\"abc\""));
    }

    @Test
    void matchesWildcard() {
        assertTrue(EntityTag.matches("\"abc\"", "*"));
    }

    @Test
    void doesNotMatchOtherValue() {
        assertFalse(EntityTag.matches("\"abc\"", "\"nope\""));
    }

    @Test
    void doesNotMatchMissingHeader() {
        assertFalse(EntityTag.matches("\"abc\"", null));
        assertFalse(EntityTag.matches("\"abc\"", " "));
    }
}

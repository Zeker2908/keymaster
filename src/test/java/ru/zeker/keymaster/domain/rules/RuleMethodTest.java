package ru.zeker.keymaster.domain.rules;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleMethodTest {

    @Test
    void normalizesMethodToUpperCase() {
        assertEquals("GET", RuleMethod.normalize("get"));
        assertEquals("OPTIONS", RuleMethod.normalize("options"));
        assertEquals("*", RuleMethod.normalize("*"));
    }

    @Test
    void parsesAnyMethod() {
        RuleMethod method = RuleMethod.parse("*");

        assertTrue(method.isAny());
        assertEquals("*", method.value());
        assertTrue(method.matches("GET"));
        assertTrue(method.matches("PURGE"));
    }

    @Test
    void parsesExactMethodCaseInsensitively() {
        RuleMethod method = RuleMethod.parse("get");

        assertFalse(method.isAny());
        assertEquals("GET", method.value());
        assertTrue(method.matches("GET"));
        assertFalse(method.matches("get"));
        assertFalse(method.matches("POST"));
    }

    @Test
    void rejectsUnsupportedMethods() {
        for (String method : new String[]{"PURGE", "g*t"}) {
            assertThrows(RulePatternException.class, () -> RuleMethod.parse(method), method);
        }
    }

    @Test
    void rejectsInvalidMethods() {
        for (String method : new String[]{"", "G E T", "GET\n", "GÉT", "GET/POST"}) {
            assertThrows(RulePatternException.class, () -> RuleMethod.parse(method), method);
        }
    }
}

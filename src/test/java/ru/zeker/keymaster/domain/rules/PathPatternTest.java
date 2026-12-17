package ru.zeker.keymaster.domain.rules;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PathPatternTest {

    @Test
    void parsesValidPatterns() {
        for (String path : new String[]{
                "/", "/a", "/a/b", "/users/{id}", "/users/{id}/orders", "/**", "/a/**", "/{id}"
        }) {
            assertEquals(path, PathPattern.parse(path).value());
        }
    }

    @Test
    void rejectsPatternWithoutLeadingSlash() {
        RulePatternException error = assertThrows(RulePatternException.class,
                () -> PathPattern.parse("a/b"));

        assertTrue(error.getMessage().contains("must start with '/'"));
        assertTrue(error.getMessage().contains("\"a/b\""));
    }

    @Test
    void rejectsEmptySegments() {
        for (String path : new String[]{"/a/", "/a//b", "//"}) {
            assertThrows(RulePatternException.class, () -> PathPattern.parse(path), path);
        }
    }

    @Test
    void rejectsRestNotAtTheEnd() {
        assertThrows(RulePatternException.class, () -> PathPattern.parse("/a/**/b"));
        assertThrows(RulePatternException.class, () -> PathPattern.parse("/**/**"));
    }

    @Test
    void rejectsInvalidParams() {
        for (String path : new String[]{"/users/{}", "/users/{1a}", "/users/{a-b}", "/users/{a b}"}) {
            assertThrows(RulePatternException.class, () -> PathPattern.parse(path), path);
        }
    }

    @Test
    void rejectsReservedCharactersInLiterals() {
        for (String path : new String[]{"/a*", "/a{id}", "/{id", "/id}", "/***"}) {
            assertThrows(RulePatternException.class, () -> PathPattern.parse(path), path);
        }
    }

    @Test
    void rejectsPathsUnsafeForTheGateway() {
        for (String path : new String[]{
                "/a\\b", "/a;b", "/a%20b", "/a b", "/a\tb", "/a\nb", "/a/./b", "/a/../b"
        }) {
            assertThrows(RulePatternException.class, () -> PathPattern.parse(path), path);
        }
    }

    @Test
    void acceptsOnlySafeLiteralCharacters() {
        for (String path : new String[]{"/A-z_0.9~", "/a.b", "/a~b", "/a-b", "/api/keymaster/v1"}) {
            assertEquals(path, PathPattern.parse(path).value());
        }
    }

    @Test
    void rejectsLiteralsOutsideAllowedCharacterSet() {
        for (String path : new String[]{
                "/a:b", "/a<b", "/a>b", "/a=b", "/a&b", "/a,b", "/a@b", "/a'b", "/a(b)"
        }) {
            assertThrows(RulePatternException.class, () -> PathPattern.parse(path), path);
        }
    }

    @Test
    void matchesRoot() {
        PathPattern pattern = PathPattern.parse("/");

        assertTrue(pattern.matches("/"));
        assertFalse(pattern.matches("/a"));
        assertFalse(pattern.matches(""));
    }

    @Test
    void matchesLiteralsExactly() {
        PathPattern pattern = PathPattern.parse("/a/b");

        assertTrue(pattern.matches("/a/b"));
        assertFalse(pattern.matches("/a/x"));
        assertFalse(pattern.matches("/x/b"));
        assertFalse(pattern.matches("/a"));
        assertFalse(pattern.matches("/a/b/c"));
        assertFalse(pattern.matches("/A/b"));
    }

    @Test
    void matchesSingleParam() {
        PathPattern pattern = PathPattern.parse("/users/{id}");

        assertTrue(pattern.matches("/users/42"));
        assertTrue(pattern.matches("/users/abc-def"));
        assertFalse(pattern.matches("/users/"));
        assertFalse(pattern.matches("/users"));
        assertFalse(pattern.matches("/users/42/x"));
        assertFalse(pattern.matches("/users/42/"));
    }

    @Test
    void matchesParamsInTheMiddle() {
        PathPattern pattern = PathPattern.parse("/users/{id}/orders");

        assertTrue(pattern.matches("/users/7/orders"));
        assertFalse(pattern.matches("/users/7/items"));
        assertFalse(pattern.matches("/users//orders"));
    }

    @Test
    void matchesRestWithAnyTail() {
        PathPattern pattern = PathPattern.parse("/api/**");

        assertTrue(pattern.matches("/api"));
        assertTrue(pattern.matches("/api/users"));
        assertTrue(pattern.matches("/api/users/42/orders"));
        assertTrue(pattern.matches("/api/users/42/"));
        assertFalse(pattern.matches("/other/users"));
        assertFalse(pattern.matches("/ap/users"));
    }

    @Test
    void restAloneMatchesEveryPath() {
        PathPattern pattern = PathPattern.parse("/**");

        assertTrue(pattern.matches("/"));
        assertTrue(pattern.matches("/a/b/c"));
        assertFalse(pattern.matches("a/b"));
    }

    @Test
    void requiresLeadingSlashForConcretePath() {
        PathPattern pattern = PathPattern.parse("/a");

        assertFalse(pattern.matches("a"));
        assertFalse(pattern.matches(null));
    }

    @Test
    void detectsPatternsThatCanMatchUnderPrefix() {
        assertTrue(PathPattern.parse("/admin").canMatchUnder("/admin"));
        assertTrue(PathPattern.parse("/admin/foo").canMatchUnder("/admin"));
        assertTrue(PathPattern.parse("/admin/{id}").canMatchUnder("/admin"));
        assertTrue(PathPattern.parse("/admin/**").canMatchUnder("/admin"));
        assertTrue(PathPattern.parse("/{x}/**").canMatchUnder("/admin"));
        assertTrue(PathPattern.parse("/{x}/foo").canMatchUnder("/admin"));
        assertTrue(PathPattern.parse("/**").canMatchUnder("/admin"));

        assertFalse(PathPattern.parse("/").canMatchUnder("/admin"));
        assertFalse(PathPattern.parse("/admin").canMatchUnder("/admin/x"));
        assertFalse(PathPattern.parse("/admin-panel").canMatchUnder("/admin"));
        assertFalse(PathPattern.parse("/public/**").canMatchUnder("/admin"));
    }
}

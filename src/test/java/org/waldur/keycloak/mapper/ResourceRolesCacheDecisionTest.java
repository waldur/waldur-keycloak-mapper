package org.waldur.keycloak.mapper;

import org.junit.jupiter.api.Test;
import org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.CachedAnswer;
import org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.Decision;
import org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.Lookup;
import org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.Outcome;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.decide;

class ResourceRolesCacheDecisionTest {

    private static final long NOW = 1_000_000;
    private static final long MAX_AGE = 3600;
    private static final Lookup OK = new Lookup(List.of("g1", "g2"), null);
    private static final Lookup EMPTY = new Lookup(List.of(), null);
    private static final Lookup ERROR = new Lookup(null, "HTTP 503");

    @Test
    void success_withoutCache_writesEntry() {
        Decision d = decide(OK, null, NOW, MAX_AGE, true, true);
        assertEquals(Outcome.FRESH, d.outcome());
        assertEquals(List.of("g1", "g2"), d.groups());
        assertTrue(d.writeCache());
    }

    @Test
    void success_sameGroupsRecentEntry_skipsWrite() {
        Decision d = decide(OK, new CachedAnswer(List.of("g1", "g2"), NOW - 100), NOW, MAX_AGE, false, true);
        assertEquals(Outcome.FRESH, d.outcome());
        assertFalse(d.writeCache());
    }

    @Test
    void success_sameGroupsEntryOlderThanQuarterMaxAge_rewrites() {
        Decision d = decide(OK, new CachedAnswer(List.of("g1", "g2"), NOW - MAX_AGE / 4), NOW, MAX_AGE, false, true);
        assertTrue(d.writeCache());
    }

    @Test
    void success_changedGroups_rewrites() {
        Decision d = decide(OK, new CachedAnswer(List.of("g1"), NOW - 1), NOW, MAX_AGE, false, true);
        assertTrue(d.writeCache());
    }

    @Test
    void emptyAnswer_overwritesCachedGroups_soRevokeSurvivesOutage() {
        Decision d = decide(EMPTY, new CachedAnswer(List.of("g1"), NOW - 1), NOW, MAX_AGE, false, true);
        assertEquals(Outcome.FRESH, d.outcome());
        assertEquals(List.of(), d.groups());
        assertTrue(d.writeCache());

        Decision later = decide(ERROR, new CachedAnswer(List.of(), NOW), NOW + 10, MAX_AGE, true, true);
        assertEquals(Outcome.CACHED, later.outcome());
        assertEquals(List.of(), later.groups());
    }

    @Test
    void error_withCache_servesCachedAtLoginAndRefresh() {
        CachedAnswer cached = new CachedAnswer(List.of("g1"), NOW - 120);
        for (boolean login : new boolean[] {false, true}) {
            Decision d = decide(ERROR, cached, NOW, MAX_AGE, login, true);
            assertEquals(Outcome.CACHED, d.outcome());
            assertEquals(List.of("g1"), d.groups());
            assertEquals(120, d.cacheAgeSeconds());
            assertFalse(d.writeCache());
        }
    }

    @Test
    void error_withExpiredCache_fallsBackToCurrentBehaviour() {
        CachedAnswer stale = new CachedAnswer(List.of("g1"), NOW - MAX_AGE);
        assertEquals(Outcome.FAIL, decide(ERROR, stale, NOW, MAX_AGE, false, true).outcome());
        assertEquals(Outcome.NO_GROUPS, decide(ERROR, stale, NOW, MAX_AGE, true, true).outcome());
    }

    @Test
    void error_withoutCache() {
        assertEquals(Outcome.FAIL, decide(ERROR, null, NOW, MAX_AGE, false, true).outcome());
        assertEquals(Outcome.NO_GROUPS, decide(ERROR, null, NOW, MAX_AGE, false, false).outcome());
        Decision d = decide(ERROR, null, NOW, MAX_AGE, true, true);
        assertEquals(Outcome.NO_GROUPS, d.outcome());
        assertNull(d.groups());
    }

    @Test
    void cacheDisabled_neverWritesNorServes() {
        CachedAnswer cached = new CachedAnswer(List.of("g1"), NOW - 1);
        assertFalse(decide(OK, null, NOW, 0, false, true).writeCache());
        assertEquals(Outcome.FAIL, decide(ERROR, cached, NOW, 0, false, true).outcome());
        assertEquals(Outcome.NO_GROUPS, decide(ERROR, cached, NOW, 0, true, true).outcome());
    }

    @Test
    void userinfoAndRefreshAreNonLogin_authorizationCodeIsLogin() {
        String base = "/realms/lab/protocol/openid-connect/";
        assertFalse(WaldurOIDCResourceRolesMapper.isLoginRequest(base + "userinfo", null));
        assertFalse(WaldurOIDCResourceRolesMapper.isLoginRequest(base + "userinfo/", null));
        // POSTed userinfo with a stray grant_type is still userinfo
        assertFalse(WaldurOIDCResourceRolesMapper.isLoginRequest(base + "userinfo", "authorization_code"));
        assertFalse(WaldurOIDCResourceRolesMapper.isLoginRequest(base + "token", "refresh_token"));
        assertFalse(WaldurOIDCResourceRolesMapper.isLoginRequest(base + "token", "password"));
        assertFalse(WaldurOIDCResourceRolesMapper.isLoginRequest(null, null));
        assertTrue(WaldurOIDCResourceRolesMapper.isLoginRequest(base + "token", "authorization_code"));
        assertTrue(WaldurOIDCResourceRolesMapper.isLoginRequest(base + "auth", null));
        assertTrue(WaldurOIDCResourceRolesMapper.isLoginRequest("/realms/lab/login-actions/authenticate", null));
    }

    @Test
    void userinfoDuringOutage_failsWithoutCache_servesCacheWithIt() {
        boolean login = WaldurOIDCResourceRolesMapper.isLoginRequest("/realms/lab/protocol/openid-connect/userinfo", null);
        assertEquals(Outcome.FAIL, decide(ERROR, null, NOW, 0, login, true).outcome());
        Decision cached = decide(ERROR, new CachedAnswer(List.of("g1"), NOW - 5), NOW, MAX_AGE, login, true);
        assertEquals(Outcome.CACHED, cached.outcome());
        assertEquals(List.of("g1"), cached.groups());
    }

    @Test
    void storedValueRoundTripsAndRejectsMalformed() {
        Map<String, String> encoded = WaldurOIDCResourceRolesMapper.encodeCachedAnswer(List.of("a", "b\"c"), 42);
        assertEquals(new CachedAnswer(List.of("a", "b\"c"), 42), WaldurOIDCResourceRolesMapper.decodeCachedAnswer(encoded));
        assertEquals(new CachedAnswer(List.of(), 7),
                WaldurOIDCResourceRolesMapper.decodeCachedAnswer(WaldurOIDCResourceRolesMapper.encodeCachedAnswer(List.of(), 7)));
        assertNull(WaldurOIDCResourceRolesMapper.decodeCachedAnswer(null));
        assertNull(WaldurOIDCResourceRolesMapper.decodeCachedAnswer(Map.of("groups", "{}", "at", "1")));
        assertNull(WaldurOIDCResourceRolesMapper.decodeCachedAnswer(Map.of("groups", "[]", "at", "x")));
    }

    @Test
    void parsesMaxAgeAndBuildsStoreKey() {
        assertEquals(0, WaldurOIDCResourceRolesMapper.parseMaxAge(null));
        assertEquals(0, WaldurOIDCResourceRolesMapper.parseMaxAge("abc"));
        assertEquals(0, WaldurOIDCResourceRolesMapper.parseMaxAge("-5"));
        assertEquals(900, WaldurOIDCResourceRolesMapper.parseMaxAge(" 900 "));
        assertEquals("waldur-resource-roles:r1:u1:m1", WaldurOIDCResourceRolesMapper.storeKey("r1", "u1", "m1"));
    }
}

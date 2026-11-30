package org.waldur.keycloak.mapper;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.representations.IDToken;
import org.keycloak.services.ErrorResponseException;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.UriInfo;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.net.http.HttpTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.ALLOW_INSECURE_KEY;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.API_TLS_VALIDATE_KEY;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.API_URL_KEY;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.CACHE_MAX_AGE_KEY;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.OFFERING_UUIDS_KEY;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.ON_REFUSED_FAIL_CLOSED;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.ON_REFUSED_FREEZE;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.ON_REFUSED_KEY;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.TOKEN_ENV_KEY;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.configError;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.isLoginRequest;

/**
 * Drives {@code setClaim} end to end against stand-in Keycloak objects (JDK proxies) and a fake Waldur.
 */
class ResourceRolesMapperFlowTest {

    private static final String CIVIL = "EE38001010001";
    private static final String RESOURCE_UUID = "9b1e0c2d3f4a4b5c8d6e7f8091a2b3c4";
    private static final String BODY = "[{\"scope_type\":\"resource\",\"role_name\":\"admin\",\"resource_uuid\":\""
            + RESOURCE_UUID + "\",\"resource_backend_id\":\"c-m-1\"}]";
    private static final String GROUP = "c_c-m-1_" + RESOURCE_UUID + "_cluster_admin";

    private static final String TOKEN_PATH = "/realms/r/protocol/openid-connect/token";
    private static final String USERINFO_PATH = "/realms/r/protocol/openid-connect/userinfo";

    private WaldurOIDCResourceRolesMapper mapper;
    private final List<String> requestedUrls = new ArrayList<>();
    private Function<String, WaldurHttpClient.Response> waldur;
    private Map<String, String> config;
    private final Map<String, Map<String, String>> store = new HashMap<>();

    @BeforeEach
    void setUp() {
        mapper = new WaldurOIDCResourceRolesMapper();
        mapper.environment = name -> name.equals("WALDUR_MAPPER_TOKEN") ? "secret" : null;
        waldur = url -> new WaldurHttpClient.Response(200, BODY);
        mapper.fetcher = (url, token, tls) -> {
            requestedUrls.add(url);
            return waldur.apply(url);
        };
        config = new HashMap<>(WaldurOIDCResourceRolesMapper
                .create("m", "https://waldur.example.com/api/", "off-1", "roles", true, true, true)
                .getConfig());
    }

    // ------------------------------------------------------------------
    // Stand-ins
    // ------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static <T> T stub(Class<T> type, Map<String, Function<Object[], Object>> methods) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            Function<Object[], Object> handler = methods.get(method.getName());
            if (handler != null) {
                return handler.apply(args);
            }
            switch (method.getName()) {
                case "hashCode": return System.identityHashCode(proxy);
                case "equals": return proxy == args[0];
                case "toString": return type.getSimpleName() + " stub";
                default: throw new UnsupportedOperationException(type.getSimpleName() + "." + method.getName());
            }
        });
    }

    /** A request at {@code path} with an optional grant type, for a user with or without a TARA link. */
    private KeycloakSession session(String path, String grantType, String federatedUserId) {
        RealmModel realm = stub(RealmModel.class, Map.of("getId", a -> "realm-1"));
        UserProvider users = stub(UserProvider.class, Map.of("getFederatedIdentity", a -> {
            if (federatedUserId == null || !"TARA".equals(a[2])) {
                return null;
            }
            return new FederatedIdentityModel("TARA", federatedUserId, "alice");
        }));
        UriInfo uri = stub(UriInfo.class, Map.of("getPath", a -> path));
        MultivaluedHashMap<String, String> form = new MultivaluedHashMap<>();
        if (grantType != null) {
            form.add("grant_type", grantType);
        }
        HttpRequest request = stub(HttpRequest.class, Map.of(
                "getUri", a -> uri,
                "getDecodedFormParameters", a -> form));
        KeycloakContext context = stub(KeycloakContext.class, Map.of(
                "getUri", a -> null,
                "getHttpRequest", a -> request,
                "getRealm", a -> realm));
        SingleUseObjectProvider singleUse = stub(SingleUseObjectProvider.class, Map.of(
                "get", a -> store.get((String) a[0]),
                "put", a -> {
                    store.put((String) a[0], (Map<String, String>) a[2]);
                    return null;
                }));
        Map<String, Object> attributes = new HashMap<>();
        return stub(KeycloakSession.class, Map.of(
                "users", a -> users,
                "getContext", a -> context,
                "singleUseObjects", a -> singleUse,
                "getAttribute", a -> attributes.get((String) a[0]),
                "setAttribute", a -> {
                    attributes.put((String) a[0], a[1]);
                    return null;
                }));
    }

    private UserSessionModel userSession() {
        RealmModel realm = stub(RealmModel.class, Map.of("getId", a -> "realm-1"));
        UserModel user = stub(UserModel.class, Map.of(
                "getId", a -> "user-1",
                "getUsername", a -> CIVIL.toLowerCase()));
        return stub(UserSessionModel.class, Map.of("getUser", a -> user, "getRealm", a -> realm));
    }

    private IDToken run(KeycloakSession session) {
        ProtocolMapperModel model = new ProtocolMapperModel();
        model.setId("mapper-1");
        model.setName("m");
        model.setConfig(config);
        IDToken token = new IDToken();
        token.getOtherClaims().put("roles", List.of("existing"));
        mapper.setClaim(token, model, userSession(), session, null);
        return token;
    }

    private KeycloakSession refresh() {
        return session(TOKEN_PATH, "refresh_token", CIVIL);
    }

    private KeycloakSession login() {
        return session(TOKEN_PATH, "authorization_code", CIVIL);
    }

    // ------------------------------------------------------------------
    // setClaim / resolve
    // ------------------------------------------------------------------

    @Test
    void success_mergesGroupsIntoClaim() {
        IDToken token = run(refresh());
        assertEquals(List.of("existing", GROUP), token.getOtherClaims().get("roles"));
        assertEquals(1, requestedUrls.size());
        assertTrue(requestedUrls.get(0).endsWith("civil_number=" + CIVIL));
    }

    @Test
    void outageOutsideLogin_fails503() {
        waldur = url -> new WaldurHttpClient.Response(503, "");
        ErrorResponseException e = assertThrows(ErrorResponseException.class, () -> run(refresh()));
        assertEquals(503, e.getResponse().getStatus());
    }

    @Test
    void outageOnUserinfo_fails503() {
        waldur = url -> new WaldurHttpClient.Response(502, "");
        assertThrows(ErrorResponseException.class, () -> run(session(USERINFO_PATH, null, CIVIL)));
    }

    @Test
    void outageAtLogin_leavesClaimUntouched() {
        mapper.fetcher = (url, token, tls) -> {
            throw new HttpTimeoutException("request timed out");
        };
        IDToken token = run(login());
        assertEquals(List.of("existing"), token.getOtherClaims().get("roles"));
    }

    @Test
    void outage_servesCachedGroups() {
        config.put(CACHE_MAX_AGE_KEY, "3600");
        run(login());
        assertEquals(1, store.size());
        waldur = url -> new WaldurHttpClient.Response(503, "");
        IDToken token = run(refresh());
        assertEquals(List.of("existing", GROUP), token.getOtherClaims().get("roles"));
    }

    @Test
    void lookupRunsOncePerRequest() {
        KeycloakSession session = refresh();
        run(session);
        run(session);
        run(session);
        assertEquals(1, requestedUrls.size());
    }

    @Test
    void userWithoutTaraLink_getsNoGroupsAndNoRequest() {
        IDToken token = run(session(TOKEN_PATH, "refresh_token", null));
        assertEquals(List.of("existing"), token.getOtherClaims().get("roles"));
        assertTrue(requestedUrls.isEmpty(), "the username must never be used as the civil number");
    }

    @Test
    void linkOfAnotherProvider_isNotTrusted() {
        config.put(WaldurOIDCResourceRolesMapper.IDP_ALIAS_KEY, "OTHER");
        run(refresh());
        assertTrue(requestedUrls.isEmpty());
    }

    // ------------------------------------------------------------------
    // Waldur refusing the mapper (401/403/404)
    // ------------------------------------------------------------------

    @Test
    void refused_failClosed_emitsNoWaldurGroupsEvenWithCache() {
        config.put(CACHE_MAX_AGE_KEY, "3600");
        run(login());
        for (int status : new int[] {401, 403, 404}) {
            waldur = url -> new WaldurHttpClient.Response(status, "{}");
            for (KeycloakSession session : List.of(login(), refresh(), session(USERINFO_PATH, null, CIVIL))) {
                IDToken token = run(session);
                assertEquals(List.of("existing"), token.getOtherClaims().get("roles"), "status " + status);
            }
        }
    }

    @Test
    void refused_freeze_behavesLikeOutage() {
        config.put(ON_REFUSED_KEY, ON_REFUSED_FREEZE);
        for (int status : new int[] {401, 403, 404}) {
            waldur = url -> new WaldurHttpClient.Response(status, "{}");
            assertThrows(ErrorResponseException.class, () -> run(refresh()), "status " + status);
            assertEquals(List.of("existing"), run(login()).getOtherClaims().get("roles"));
        }
    }

    @Test
    void refused_freeze_servesCachedGroups() {
        config.put(ON_REFUSED_KEY, ON_REFUSED_FREEZE);
        config.put(CACHE_MAX_AGE_KEY, "3600");
        run(login());
        waldur = url -> new WaldurHttpClient.Response(403, "{}");
        assertEquals(List.of("existing", GROUP), run(refresh()).getOtherClaims().get("roles"));
    }

    @Test
    void serverErrorIsAnOutageNotARefusal() {
        waldur = url -> new WaldurHttpClient.Response(500, "");
        assertThrows(ErrorResponseException.class, () -> run(refresh()));
    }

    // ------------------------------------------------------------------
    // Configuration checks
    // ------------------------------------------------------------------

    @Test
    void tokenEnvVar_mustStartWithWaldurPrefix() {
        config.put(TOKEN_ENV_KEY, "KEYCLOAK_ADMIN_PASSWORD");
        mapper.environment = name -> "leaked";
        assertNotNull(configError(config));
        assertFailsClosed();

        config.put(TOKEN_ENV_KEY, "WALDUR_OTHER_TOKEN");
        assertNull(configError(config));
    }

    /**
     * A misconfiguration fails closed: no request, no 503, no cached groups, on every kind of request and
     * in both refusal modes. The cache is primed first with a working configuration to prove it is ignored.
     */
    private void assertFailsClosed() {
        Map<String, String> broken = new HashMap<>(config);
        Function<String, String> brokenEnv = mapper.environment;
        config.put(TOKEN_ENV_KEY, "WALDUR_MAPPER_TOKEN");
        config.put(API_URL_KEY, "https://waldur.example.com/api/");
        config.put(OFFERING_UUIDS_KEY, "off-1");
        config.put(API_TLS_VALIDATE_KEY, "true");
        config.put(CACHE_MAX_AGE_KEY, "3600");
        mapper.environment = name -> name.equals("WALDUR_MAPPER_TOKEN") ? "secret" : null;
        run(login());
        requestedUrls.clear();

        for (String mode : List.of(ON_REFUSED_FAIL_CLOSED, ON_REFUSED_FREEZE)) {
            config.clear();
            config.putAll(broken);
            config.put(CACHE_MAX_AGE_KEY, "3600");
            config.put(ON_REFUSED_KEY, mode);
            mapper.environment = brokenEnv;
            for (KeycloakSession session : List.of(login(), refresh(), session(USERINFO_PATH, null, CIVIL))) {
                assertEquals(List.of("existing"), run(session).getOtherClaims().get("roles"), mode);
            }
        }
        assertTrue(requestedUrls.isEmpty());
        config.clear();
        config.putAll(broken);
    }

    @Test
    void unsetToken_failsClosed() {
        mapper.environment = name -> null;
        assertFailsClosed();
    }

    @Test
    void missingUrlOrOfferings_failClosed() {
        config.put(OFFERING_UUIDS_KEY, "");
        assertFailsClosed();
        config.put(OFFERING_UUIDS_KEY, "off-1");
        config.put(API_URL_KEY, "");
        assertFailsClosed();
    }

    @Test
    void insecureTransport_refusedUnlessAllowed() {
        config.put(API_URL_KEY, "http://waldur.local/api/");
        assertNotNull(configError(config));
        assertFailsClosed();

        config.put(API_URL_KEY, "https://waldur.example.com/api/");
        config.put(API_TLS_VALIDATE_KEY, "false");
        assertNotNull(configError(config));
        assertFailsClosed();

        config.put(ALLOW_INSECURE_KEY, "true");
        assertNull(configError(config));
        config.put(API_URL_KEY, "http://waldur.local/api/");
        assertNull(configError(config));
        run(login());
        assertEquals(1, requestedUrls.size());
    }

    @Test
    void configError_rejectsOtherSchemesAndGarbage() {
        config.put(API_URL_KEY, "ftp://waldur.example.com/api/");
        assertNotNull(configError(config));
        config.put(API_URL_KEY, "not a url");
        assertNotNull(configError(config));
        config.put(API_URL_KEY, "");
        assertNotNull(configError(config));
    }

    // ------------------------------------------------------------------
    // Personal data stays out of errors
    // ------------------------------------------------------------------

    @Test
    void transportErrorMessages_neverCarryTheUrl() {
        mapper.fetcher = (url, token, tls) -> {
            throw new IOException("failed to reach " + url);
        };
        config.put(CACHE_MAX_AGE_KEY, "0");
        ErrorResponseException e = assertThrows(ErrorResponseException.class, () -> run(refresh()));
        assertFalse(String.valueOf(e.getMessage()).contains(CIVIL));
    }

    @Test
    void invalidUrl_reportedWithFixedMessage() {
        WaldurHttpClient client = new WaldurHttpClient(
                WaldurHttpClient.sharedClient(true, java.time.Duration.ofSeconds(1)), "t", java.time.Duration.ofSeconds(1));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> client.fetch("https://waldur example/api/?civil_number=" + CIVIL));
        assertEquals("invalid Waldur request URL", e.getMessage());
        assertNull(e.getCause());
    }

    @Test
    void sharedClients_reusedPerTlsMode() {
        java.time.Duration t = java.time.Duration.ofSeconds(2);
        assertTrue(WaldurHttpClient.sharedClient(true, t) == WaldurHttpClient.sharedClient(true, t));
        assertFalse(WaldurHttpClient.sharedClient(true, t) == WaldurHttpClient.sharedClient(false, t));
    }

    // ------------------------------------------------------------------
    // Login classification
    // ------------------------------------------------------------------

    @Test
    void classifiesLoginRequests() {
        assertTrue(isLoginRequest(TOKEN_PATH, "authorization_code"));
        assertTrue(isLoginRequest("/realms/r/protocol/openid-connect/auth", null));
        assertTrue(isLoginRequest("/realms/r/login-actions/authenticate", null));

        assertFalse(isLoginRequest(TOKEN_PATH, "refresh_token"));
        assertFalse(isLoginRequest(TOKEN_PATH, "password"));
        assertFalse(isLoginRequest(TOKEN_PATH, "urn:ietf:params:oauth:grant-type:token-exchange"));
        assertFalse(isLoginRequest(USERINFO_PATH, null));
        assertFalse(isLoginRequest(USERINFO_PATH + "/", "authorization_code"));
        assertFalse(isLoginRequest(TOKEN_PATH, null));
        assertFalse(isLoginRequest(null, null));
    }

    @Test
    void classifiesLoginRequestsFromSession() {
        assertTrue(isLoginRequest(login()));
        assertFalse(isLoginRequest(refresh()));
        assertFalse(isLoginRequest(session(USERINFO_PATH, null, CIVIL)));
    }
}

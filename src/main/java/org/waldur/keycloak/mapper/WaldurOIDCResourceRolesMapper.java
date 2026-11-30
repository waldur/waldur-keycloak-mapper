package org.waldur.keycloak.mapper;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.jboss.logging.Logger;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAttributeMapperHelper;
import org.keycloak.protocol.oidc.mappers.OIDCIDTokenMapper;
import org.keycloak.protocol.oidc.mappers.UserInfoTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.IDToken;
import org.keycloak.services.ErrorResponseException;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Asks Waldur which resource (cluster) and resource-project roles a user holds in one or more
 * offerings, renders them into group names with the same templates the Rancher site agent uses
 * for its Keycloak groups, and merges them into a list claim ({@code roles} by default). Rancher
 * turns every entry of a top-level {@code roles} claim into a {@code keycloakoidc_group://} principal.
 *
 * <p>Unlike {@link WaldurOIDCOfferingAccessMapper}, nothing in Keycloak is mutated: the groups live
 * only in the issued tokens and the userinfo response.
 */
public class WaldurOIDCResourceRolesMapper extends AbstractOIDCProtocolMapper
        implements OIDCAccessTokenMapper, OIDCIDTokenMapper, UserInfoTokenMapper {

    public static final String PROVIDER_ID = "oidc-waldur-resource-roles-mapper";

    private static final Logger LOGGER = Logger.getLogger(WaldurOIDCResourceRolesMapper.class.getName());

    static final String API_URL_KEY = "url.waldur.api.value";
    static final String OFFERING_UUIDS_KEY = "uuids.waldur.offerings.value";
    static final String TOKEN_ENV_KEY = "token.waldur.env.value";
    static final String API_TLS_VALIDATE_KEY = "tls.waldur.validate";
    static final String IDP_ALIAS_KEY = "idp.alias.value";
    static final String PROJECT_GROUP_TEMPLATE_KEY = "template.waldur.project.group";
    static final String CLUSTER_GROUP_TEMPLATE_KEY = "template.waldur.cluster.group";
    static final String FAIL_ON_REFRESH_ERROR_KEY = "waldur.fail.on.refresh.error";
    static final String CACHE_MAX_AGE_KEY = "waldur.cache.max.age.seconds";
    static final String ALLOW_INSECURE_KEY = "waldur.allow.insecure.connection";
    static final String ON_REFUSED_KEY = "waldur.on.refused";

    /** {@link #ON_REFUSED_KEY}: drop the Waldur groups on every request. */
    static final String ON_REFUSED_FAIL_CLOSED = "fail_closed";
    /** {@link #ON_REFUSED_KEY}: handle it like an outage (503 outside login, cached groups if any). */
    static final String ON_REFUSED_FREEZE = "freeze";

    /** Only environment variables with this prefix may hold the token, so the mapper cannot read arbitrary process secrets. */
    static final String TOKEN_ENV_PREFIX = "WALDUR_";

    static final String DEFAULT_TOKEN_ENV = "WALDUR_MAPPER_TOKEN";
    static final String DEFAULT_IDP_ALIAS = "TARA";
    // Same defaults as the rancher-kc-crd site agent (group_name_template, cluster_group_name_template).
    static final String DEFAULT_PROJECT_GROUP_TEMPLATE = "c_${cluster_id}_${rp_uuid}_${role_name}";
    static final String DEFAULT_CLUSTER_GROUP_TEMPLATE = "c_${cluster_id}_${resource_uuid}_cluster_${role_name}";
    static final String DEFAULT_CLAIM_NAME = "roles";

    static final String SCOPE_RESOURCE = "resource";
    static final String SCOPE_RESOURCE_PROJECT = "resource_project";

    // Keycloak's GROUP.NAME column is varchar(255); the agent refuses to render longer names.
    static final int MAX_GROUP_NAME_LENGTH = 255;

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);

    /** Variables this mapper can fill from the Waldur response. */
    static final Set<String> SUPPORTED_VARIABLES = Set.of("cluster_id", "resource_uuid", "rp_uuid", "rp_uuid_short", "role_name");

    /**
     * Variables the agent fills but this endpoint does not return. A template using them cannot be
     * rendered identically here, so entries for it are skipped rather than emitted with a literal
     * placeholder that would never match a Keycloak group.
     */
    static final Set<String> UNSUPPORTED_AGENT_VARIABLES =
            Set.of("project_name", "customer_slug", "project_slug", "resource_slug");

    /** Python's {@code string.Template} pattern: {@code $$}, {@code $name}, {@code ${name}}, or a bare {@code $}. */
    private static final Pattern TEMPLATE_PATTERN = Pattern.compile(
            "\\$(?:(\\$)|([_a-zA-Z][_a-zA-Z0-9]*)|\\{([_a-zA-Z][_a-zA-Z0-9]*)\\}|())");

    /** Waldur statuses that mean it refuses the mapper itself rather than being unavailable. */
    static final Set<Integer> REFUSED_STATUSES = Set.of(401, 403, 404);

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final List<ProviderConfigProperty> configProperties = new ArrayList<>();

    static {
        configProperties.add(new ProviderConfigProperty(
                API_URL_KEY,
                "Waldur API URL",
                "URL to the Waldur API including trailing slash, e.g. https://waldur.example.com/api/",
                ProviderConfigProperty.STRING_TYPE,
                ""));
        configProperties.add(new ProviderConfigProperty(
                OFFERING_UUIDS_KEY,
                "Waldur Offering UUIDs",
                "Comma-separated UUIDs of the Waldur offerings to query. Each offering is asked separately and the groups are concatenated.",
                ProviderConfigProperty.STRING_TYPE,
                ""));
        configProperties.add(new ProviderConfigProperty(
                TOKEN_ENV_KEY,
                "Token environment variable",
                "Name of the environment variable of the Keycloak process that holds the Waldur API token. Must start with WALDUR_. The token itself is never stored in the mapper configuration.",
                ProviderConfigProperty.STRING_TYPE,
                DEFAULT_TOKEN_ENV));
        configProperties.add(new ProviderConfigProperty(
                API_TLS_VALIDATE_KEY,
                "TLS validation enabled",
                "Validate the Waldur API server certificate. Turning it off is refused unless \"Allow insecure Waldur connection\" is on.",
                ProviderConfigProperty.BOOLEAN_TYPE,
                true));
        configProperties.add(new ProviderConfigProperty(
                IDP_ALIAS_KEY,
                "Identity provider alias",
                "Alias of the trusted identity provider whose federated identity link holds the user's civil number. A user without such a link gets no Waldur groups.",
                ProviderConfigProperty.STRING_TYPE,
                DEFAULT_IDP_ALIAS));
        configProperties.add(new ProviderConfigProperty(
                PROJECT_GROUP_TEMPLATE_KEY,
                "Project group template",
                "Group name for a resource-project role. Variables: ${cluster_id}, ${resource_uuid}, ${rp_uuid}, ${rp_uuid_short}, ${role_name}. Must match the site agent's group_name_template.",
                ProviderConfigProperty.STRING_TYPE,
                DEFAULT_PROJECT_GROUP_TEMPLATE));
        configProperties.add(new ProviderConfigProperty(
                CLUSTER_GROUP_TEMPLATE_KEY,
                "Cluster group template",
                "Group name for a resource (cluster) role. Variables: ${cluster_id}, ${resource_uuid}, ${role_name}. Must match the site agent's cluster_group_name_template.",
                ProviderConfigProperty.STRING_TYPE,
                DEFAULT_CLUSTER_GROUP_TEMPLATE));
        configProperties.add(new ProviderConfigProperty(
                FAIL_ON_REFRESH_ERROR_KEY,
                "Fail on non-login error",
                "When Waldur cannot be asked (and no cached answer exists), fail every request except the interactive login (authorization_code grant or the authorization endpoint) with HTTP 503: refresh_token grants, userinfo calls and the rest. The client (Rancher) then keeps its last-known groups instead of receiving an empty list.",
                ProviderConfigProperty.BOOLEAN_TYPE,
                true));

        configProperties.add(new ProviderConfigProperty(
                CACHE_MAX_AGE_KEY,
                "Cache max age (seconds)",
                "Keep the last successful Waldur answer per user for this long and serve it when Waldur cannot be asked, at login and on refresh. A role revoked shortly before an outage keeps working until the entry expires; access granted during the outage is not visible. 0 disables the cache.",
                ProviderConfigProperty.STRING_TYPE,
                "0"));

        ProviderConfigProperty onRefused = new ProviderConfigProperty(
                ON_REFUSED_KEY,
                "When Waldur refuses the mapper",
                "What to do when Waldur answers 401, 403 or 404: the mapper token expired or was deactivated, the offering does not expose civil_number, or the offering UUID is wrong. "
                        + "fail_closed: log an error and add no Waldur groups on any request, so Rancher removes Waldur-granted access and revokes keep working. "
                        + "freeze: handle it like an outage (non-login requests fail with 503, cached groups are served), so users keep their access but revokes stop taking effect.",
                ProviderConfigProperty.LIST_TYPE,
                ON_REFUSED_FAIL_CLOSED);
        onRefused.setOptions(List.of(ON_REFUSED_FAIL_CLOSED, ON_REFUSED_FREEZE));
        configProperties.add(onRefused);

        configProperties.add(new ProviderConfigProperty(
                ALLOW_INSECURE_KEY,
                "Allow insecure Waldur connection (development only)",
                "Allow an http:// Waldur API URL or TLS validation turned off. Without it either is a configuration error and no request is sent.",
                ProviderConfigProperty.BOOLEAN_TYPE,
                false));

        OIDCAttributeMapperHelper.addTokenClaimNameConfig(configProperties);
        for (ProviderConfigProperty property : configProperties) {
            if (OIDCAttributeMapperHelper.TOKEN_CLAIM_NAME.equals(property.getName())) {
                property.setDefaultValue(DEFAULT_CLAIM_NAME);
            }
        }
        OIDCAttributeMapperHelper.addIncludeInTokensConfig(configProperties, WaldurOIDCResourceRolesMapper.class);
    }

    /** Signals that Waldur could not be asked or gave an unusable answer. */
    static final class WaldurLookupException extends Exception {
        WaldurLookupException(String message) {
            super(message);
        }
    }

    /**
     * Outcome of asking Waldur. {@code groups} is null when the lookup failed; {@code refused} marks a
     * failure where Waldur refused the mapper itself (401/403/404) rather than being unavailable;
     * {@code misconfigured} one where the mapper's own configuration is unusable and no request was sent.
     */
    record Lookup(List<String> groups, String error, boolean refused, boolean misconfigured) {
        Lookup(List<String> groups, String error) {
            this(groups, error, false, false);
        }

        Lookup(List<String> groups, String error, boolean refused) {
            this(groups, error, refused, false);
        }

        static Lookup misconfiguration(String error) {
            return new Lookup(null, "configuration error: " + error, false, true);
        }

        boolean failed() {
            return groups == null;
        }
    }

    /** Sends one GET to Waldur. A seam so tests can answer without a server. */
    interface Fetcher {
        WaldurHttpClient.Response fetch(String url, String token, boolean tlsValidation)
                throws IOException, InterruptedException;
    }

    private static final Fetcher HTTP_FETCHER = (url, token, tlsValidation) ->
            new WaldurHttpClient(WaldurHttpClient.sharedClient(tlsValidation, CONNECT_TIMEOUT), token, REQUEST_TIMEOUT)
                    .fetch(url);

    Fetcher fetcher = HTTP_FETCHER;
    Function<String, String> environment = System::getenv;

    /** Last successful answer kept in the cross-request store: groups and when Waldur gave them (epoch seconds). */
    record CachedAnswer(List<String> groups, long at) {}

    enum Outcome {
        /** Waldur answered; emit its groups. */
        FRESH,
        /** Waldur failed; emit the cached groups. */
        CACHED,
        /** Waldur failed, nothing cached; emit no Waldur groups. */
        NO_GROUPS,
        /** Waldur failed outside the interactive login, nothing cached; fail the request. */
        FAIL,
        /** Waldur refused the mapper and the setting is fail closed; emit an empty Waldur group list. */
        REFUSED
    }

    /**
     * What to emit for one request and whether to (re)write the cache entry.
     * {@code groups} is null for {@link Outcome#NO_GROUPS} and {@link Outcome#FAIL}.
     */
    record Decision(Outcome outcome, List<String> groups, boolean writeCache, long cacheAgeSeconds, String error) {}

    // ------------------------------------------------------------------
    // Pure helpers (unit-tested without a Keycloak runtime)
    // ------------------------------------------------------------------

    /**
     * Decide between Waldur's answer, the cached one, and failure.
     *
     * <p>A successful answer — including an empty one, so a revoke is not undone by a later outage —
     * is written when it differs from the cached entry or the entry is older than a quarter of
     * {@code maxAgeSeconds}, which bounds writes to a few per user per max-age instead of one per token.
     * On failure a cached entry younger than {@code maxAgeSeconds} is served for every kind of request.
     * Without one, a non-login request (refresh grant, userinfo, ...) fails when {@code failOnNonLoginError}
     * is set: answering it without the Waldur groups would make Rancher drop them, while an error makes it
     * keep the last-known ones. Only the interactive login gets a token without Waldur groups.
     */
    static Decision decide(Lookup lookup, CachedAnswer cached, long now, long maxAgeSeconds,
            boolean loginRequest, boolean failOnNonLoginError) {
        return decide(lookup, cached, now, maxAgeSeconds, loginRequest, failOnNonLoginError, false);
    }

    /**
     * As above, plus the refusal setting: when Waldur refused the mapper (401/403/404) and
     * {@code freezeOnRefused} is off, the answer is {@link Outcome#REFUSED} on every request, with no
     * cached groups, so access granted through Waldur ends. With it on, a refusal is handled like an outage.
     * A misconfiguration always fails closed the same way, whatever {@code freezeOnRefused} says: it will
     * not heal by itself, and serving stale groups or 503s would hide it while revokes stop working.
     */
    static Decision decide(Lookup lookup, CachedAnswer cached, long now, long maxAgeSeconds,
            boolean loginRequest, boolean failOnNonLoginError, boolean freezeOnRefused) {
        if (lookup.failed() && (lookup.misconfigured() || (lookup.refused() && !freezeOnRefused))) {
            return new Decision(Outcome.REFUSED, Collections.emptyList(), false, 0, lookup.error());
        }
        boolean cacheEnabled = maxAgeSeconds > 0;
        CachedAnswer usable = null;
        long age = 0;
        if (cacheEnabled && cached != null && cached.groups() != null) {
            age = Math.max(0, now - cached.at());
            if (age < maxAgeSeconds) {
                usable = cached;
            }
        }
        if (!lookup.failed()) {
            boolean write = cacheEnabled
                    && (usable == null || !usable.groups().equals(lookup.groups()) || age >= maxAgeSeconds / 4);
            return new Decision(Outcome.FRESH, lookup.groups(), write, 0, null);
        }
        if (usable != null) {
            return new Decision(Outcome.CACHED, usable.groups(), false, age, lookup.error());
        }
        if (!loginRequest && failOnNonLoginError) {
            return new Decision(Outcome.FAIL, null, false, 0, lookup.error());
        }
        return new Decision(Outcome.NO_GROUPS, null, false, 0, lookup.error());
    }

    static long parseMaxAge(String value) {
        if (value == null || value.isBlank()) {
            return 0;
        }
        try {
            return Math.max(0, Long.parseLong(value.trim()));
        } catch (NumberFormatException e) {
            LOGGER.warnf("Invalid %s value, cache disabled", CACHE_MAX_AGE_KEY);
            return 0;
        }
    }

    static String storeKey(String realmId, String userId, String mapperId) {
        return "waldur-resource-roles:" + realmId + ":" + userId + ":" + mapperId;
    }

    static Map<String, String> encodeCachedAnswer(List<String> groups, long at) {
        Map<String, String> value = new HashMap<>();
        try {
            value.put("groups", JSON.writeValueAsString(groups));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        value.put("at", Long.toString(at));
        return value;
    }

    /** Decode a stored entry, or null when it is missing or malformed. */
    static CachedAnswer decodeCachedAnswer(Map<String, String> value) {
        if (value == null || value.get("groups") == null || value.get("at") == null) {
            return null;
        }
        try {
            JsonNode node = JSON.readTree(value.get("groups"));
            if (node == null || !node.isArray()) {
                return null;
            }
            List<String> groups = new ArrayList<>();
            for (JsonNode item : node) {
                groups.add(item.asText());
            }
            return new CachedAnswer(Collections.unmodifiableList(groups), Long.parseLong(value.get("at")));
        } catch (Exception e) {
            return null;
        }
    }

    static String buildUserResourceRolesUrl(String waldurUrl, String offeringUuid, String civilNumber) {
        return waldurUrl
                + "marketplace-provider-offerings/"
                + URLEncoder.encode(offeringUuid, StandardCharsets.UTF_8)
                + "/user_resource_roles/?civil_number="
                + URLEncoder.encode(civilNumber, StandardCharsets.UTF_8);
    }

    static List<String> parseOfferingUuids(String value) {
        List<String> result = new ArrayList<>();
        if (value == null) {
            return result;
        }
        for (String part : value.split(",")) {
            String trimmed = part.trim();
            if (!trimmed.isEmpty() && !result.contains(trimmed)) {
                result.add(trimmed);
            }
        }
        return result;
    }

    /**
     * Port of Python's {@code string.Template(template).safe_substitute(values)}: {@code $$} becomes
     * {@code $}, known {@code $name}/{@code ${name}} are replaced, anything else is left untouched.
     */
    static String safeSubstitute(String template, Map<String, String> values) {
        Matcher matcher = TEMPLATE_PATTERN.matcher(template);
        StringBuilder out = new StringBuilder();
        while (matcher.find()) {
            String replacement;
            if (matcher.group(1) != null) {
                replacement = "$";
            } else {
                String name = matcher.group(2) != null ? matcher.group(2) : matcher.group(3);
                if (name != null && values.containsKey(name)) {
                    replacement = values.get(name);
                } else {
                    replacement = matcher.group();
                }
            }
            matcher.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(out);
        return out.toString();
    }

    /** Names of the {@code $name}/{@code ${name}} placeholders a template refers to. */
    static Set<String> templateVariables(String template) {
        Set<String> names = new LinkedHashSet<>();
        Matcher matcher = TEMPLATE_PATTERN.matcher(template);
        while (matcher.find()) {
            String name = matcher.group(2) != null ? matcher.group(2) : matcher.group(3);
            if (name != null) {
                names.add(name);
            }
        }
        return names;
    }

    /**
     * Render a group name exactly as the agent's {@code render_group_name} would, or return null when
     * it cannot: a required value is empty, the template uses a variable this endpoint cannot supply,
     * or the result exceeds Keycloak's group-name limit (where the agent raises).
     */
    static String renderGroupName(String template, String clusterId, String roleName, String rpUuid,
            String resourceUuid) {
        if (isEmpty(template) || isEmpty(clusterId) || isEmpty(roleName)) {
            return null;
        }
        String rp = rpUuid == null ? "" : rpUuid;
        String rpNoDashes = rp.replace("-", "");
        Map<String, String> values = new HashMap<>();
        values.put("cluster_id", clusterId);
        values.put("role_name", roleName);
        values.put("resource_uuid", normalizeUuid(resourceUuid));
        values.put("rp_uuid", rp);
        values.put("rp_uuid_short", rpNoDashes.substring(0, Math.min(8, rpNoDashes.length())));
        for (String name : templateVariables(template)) {
            if (UNSUPPORTED_AGENT_VARIABLES.contains(name)) {
                return null;
            }
            if (SUPPORTED_VARIABLES.contains(name) && isEmpty(values.get(name))) {
                return null;
            }
        }
        String rendered = safeSubstitute(template, values);
        if (rendered.isEmpty() || rendered.length() > MAX_GROUP_NAME_LENGTH) {
            return null;
        }
        return rendered;
    }

    /** Turn one offering's JSON answer into group names, in response order, skipping incomplete entries. */
    static List<String> groupsFromJson(String body, String projectTemplate, String clusterTemplate)
            throws WaldurLookupException {
        JsonNode root;
        try {
            root = JSON.readTree(body);
        } catch (Exception e) {
            throw new WaldurLookupException("response is not valid JSON");
        }
        if (root == null || !root.isArray()) {
            throw new WaldurLookupException("response is not a JSON list");
        }
        List<String> groups = new ArrayList<>();
        for (JsonNode entry : root) {
            if (!entry.isObject()) {
                continue;
            }
            String scopeType = text(entry, "scope_type");
            String template;
            String rpUuid;
            if (SCOPE_RESOURCE_PROJECT.equals(scopeType)) {
                template = projectTemplate;
                rpUuid = text(entry, "resource_project_uuid");
                if (isEmpty(rpUuid)) {
                    continue;
                }
            } else if (SCOPE_RESOURCE.equals(scopeType)) {
                template = clusterTemplate;
                // The agent renders cluster groups with an empty rp_uuid.
                rpUuid = "";
            } else {
                continue;
            }
            String name = renderGroupName(template, text(entry, "resource_backend_id"), text(entry, "role_name"), rpUuid,
                    text(entry, "resource_uuid"));
            if (name != null) {
                groups.add(name);
            }
        }
        return groups;
    }

    /** Existing claim value (string or list) followed by the new groups, de-duplicated, order kept. */
    static List<String> mergeClaim(Object existing, Collection<String> groups) {
        LinkedHashSet<String> merged = new LinkedHashSet<>();
        if (existing instanceof Collection<?> collection) {
            for (Object item : collection) {
                if (item != null) {
                    merged.add(item.toString());
                }
            }
        } else if (existing instanceof Object[] array) {
            for (Object item : array) {
                if (item != null) {
                    merged.add(item.toString());
                }
            }
        } else if (existing != null) {
            merged.add(existing.toString());
        }
        merged.addAll(groups);
        return new ArrayList<>(merged);
    }

    /** Mask a civil code for logs like the agent does: first 4 and last 2 characters ({@code EE38…01}). */
    static String maskCivilCode(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        if (value.length() <= 6) {
            return "…";
        }
        return value.substring(0, 4) + "…" + value.substring(value.length() - 2);
    }

    /** A UUID as 32 lower-case hex characters, as the site agent renders it; empty when absent. */
    static String normalizeUuid(String value) {
        return value == null ? "" : value.replace("-", "").toLowerCase(Locale.ROOT);
    }

    /**
     * Check the configuration before any request is sent, or return null when it is usable. The message
     * never contains the token. Only {@code WALDUR_*} variables may hold the token, and plain HTTP or
     * disabled TLS validation need the explicit development switch.
     */
    static String configError(Map<String, String> config) {
        String waldurUrl = config.get(API_URL_KEY);
        if (isEmpty(waldurUrl) || parseOfferingUuids(config.get(OFFERING_UUIDS_KEY)).isEmpty()) {
            return "Waldur API URL or offering UUIDs not configured";
        }
        String envName = valueOr(config.get(TOKEN_ENV_KEY), DEFAULT_TOKEN_ENV);
        if (!envName.startsWith(TOKEN_ENV_PREFIX)) {
            return "token environment variable name must start with " + TOKEN_ENV_PREFIX;
        }
        String scheme;
        try {
            URI uri = URI.create(waldurUrl.trim());
            scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            if (uri.getHost() == null) {
                return "Waldur API URL has no host";
            }
        } catch (IllegalArgumentException e) {
            return "Waldur API URL is not a valid URL";
        }
        if (!scheme.equals("https") && !scheme.equals("http")) {
            return "Waldur API URL must use https";
        }
        boolean allowInsecure = parseBoolean(config.get(ALLOW_INSECURE_KEY), false);
        if (scheme.equals("http") && !allowInsecure) {
            return "Waldur API URL uses http; enable \"Allow insecure Waldur connection\" for development only";
        }
        if (!parseBoolean(config.get(API_TLS_VALIDATE_KEY), true) && !allowInsecure) {
            return "TLS validation is off; enable \"Allow insecure Waldur connection\" for development only";
        }
        return null;
    }

    static String cacheKey(String mapperId, String userId) {
        return "waldur-resource-roles:" + mapperId + ":" + userId;
    }

    /** Split a Keycloak claim name into its path, honouring {@code \.} as an escaped dot. */
    static List<String> claimPath(String claimName) {
        List<String> path = new ArrayList<>();
        for (String part : claimName.split("(?<!\\\\)\\.")) {
            path.add(part.replace("\\.", "."));
        }
        return path;
    }

    // ------------------------------------------------------------------
    // Keycloak wiring
    // ------------------------------------------------------------------

    @Override
    protected void setClaim(IDToken token, ProtocolMapperModel mappingModel, UserSessionModel userSession,
            KeycloakSession keycloakSession, ClientSessionContext clientSessionCtx) {
        Map<String, String> config = mappingModel.getConfig();
        UserModel user = userSession.getUser();

        String mapperKey = mappingModel.getId() != null ? mappingModel.getId() : mappingModel.getName();
        String key = cacheKey(mapperKey, user.getId());
        Decision decision = keycloakSession.getAttribute(key, Decision.class);
        if (decision == null) {
            decision = resolve(config, keycloakSession, userSession.getRealm(), user, mapperKey);
            keycloakSession.setAttribute(key, decision);
        }

        if (decision.outcome() == Outcome.FAIL) {
            // A plain RuntimeException would also fail the request (500), but this gives the client a
            // proper OAuth error body with 503, from the token endpoint and the userinfo endpoint alike.
            throw new ErrorResponseException("temporarily_unavailable",
                    "Waldur resource roles are temporarily unavailable", Response.Status.SERVICE_UNAVAILABLE);
        }
        if (decision.outcome() == Outcome.NO_GROUPS) {
            return;
        }

        String claimName = config.get(OIDCAttributeMapperHelper.TOKEN_CLAIM_NAME);
        if (isEmpty(claimName)) {
            claimName = DEFAULT_CLAIM_NAME;
        }
        writeClaim(token, claimName, decision.groups());
    }

    /** Ask Waldur, consult the last-known answer, and act on the decision. Runs once per request. */
    private Decision resolve(Map<String, String> config, KeycloakSession session, RealmModel realm, UserModel user,
            String mapperKey) {
        String alias = valueOr(config.get(IDP_ALIAS_KEY), DEFAULT_IDP_ALIAS);
        // The civil number is trusted only from the configured identity provider's link: a username can
        // be chosen or changed outside that provider, so it is never used as a fallback.
        FederatedIdentityModel link = session.users().getFederatedIdentity(realm, user, alias);
        String civilCode = link == null ? null : link.getUserId();
        if (isEmpty(civilCode)) {
            LOGGER.debugf("User %s has no %s identity link, adding no Waldur groups", user.getId(), alias);
            return new Decision(Outcome.FRESH, Collections.emptyList(), false, 0, null);
        }
        String masked = maskCivilCode(civilCode);

        Lookup lookup = lookup(config, civilCode);
        long maxAge = parseMaxAge(config.get(CACHE_MAX_AGE_KEY));

        // The last-known answer lives in the SingleUseObjectProvider rather than a user attribute:
        // a user attribute may be editable through the account console (and editing it would grant
        // access) or wiped by an IdP FORCE sync, while this store is not user-editable, has a native
        // TTL, and is shared across Keycloak nodes. The cost: it is lost when every node restarts.
        SingleUseObjectProvider store = maxAge > 0 ? session.singleUseObjects() : null;
        String storeKey = storeKey(realm.getId(), user.getId(), mapperKey);
        CachedAnswer cached = null;
        if (store != null) {
            try {
                cached = decodeCachedAnswer(store.get(storeKey));
            } catch (RuntimeException e) {
                LOGGER.warnf("Could not read cached Waldur groups: %s", e.getMessage());
            }
        }

        long now = System.currentTimeMillis() / 1000;
        Decision decision = decide(lookup, cached, now, maxAge,
                isLoginRequest(session), parseBoolean(config.get(FAIL_ON_REFRESH_ERROR_KEY), true),
                ON_REFUSED_FREEZE.equals(valueOr(config.get(ON_REFUSED_KEY), ON_REFUSED_FAIL_CLOSED)));

        if (decision.writeCache()) {
            try {
                store.put(storeKey, maxAge, encodeCachedAnswer(decision.groups(), now));
            } catch (RuntimeException e) {
                LOGGER.warnf("Could not cache Waldur groups: %s", e.getMessage());
            }
        }
        switch (decision.outcome()) {
            case CACHED -> LOGGER.infof("Waldur unavailable (%s), serving cached groups for civil=%s, age %ds, groups=%d",
                    decision.error(), masked, decision.cacheAgeSeconds(), decision.groups().size());
            case FAIL -> LOGGER.warnf("Waldur resource roles lookup failed for civil=%s outside login, failing the request: %s",
                    masked, decision.error());
            case REFUSED -> LOGGER.errorf("Waldur resource roles mapper failing closed (%s), adding no Waldur groups for civil=%s",
                    decision.error(), masked);
            case NO_GROUPS -> LOGGER.warnf("Waldur resource roles lookup failed for civil=%s, adding no Waldur groups: %s",
                    masked, decision.error());
            default -> { }
        }
        return decision;
    }

    private Lookup lookup(Map<String, String> config, String civilCode) {

        String problem = configError(config);
        if (problem != null) {
            LOGGER.errorf("Waldur resource roles mapper misconfigured, no request sent: %s", problem);
            return Lookup.misconfiguration(problem);
        }
        String waldurUrl = config.get(API_URL_KEY).trim();
        List<String> offerings = parseOfferingUuids(config.get(OFFERING_UUIDS_KEY));
        String envName = valueOr(config.get(TOKEN_ENV_KEY), DEFAULT_TOKEN_ENV);
        String token = environment.apply(envName);
        if (isEmpty(token)) {
            LOGGER.errorf("Waldur resource roles mapper misconfigured, no request sent: environment variable %s is not set", envName);
            return Lookup.misconfiguration("environment variable " + envName + " with the Waldur token is not set");
        }

        String projectTemplate = valueOr(config.get(PROJECT_GROUP_TEMPLATE_KEY), DEFAULT_PROJECT_GROUP_TEMPLATE);
        String clusterTemplate = valueOr(config.get(CLUSTER_GROUP_TEMPLATE_KEY), DEFAULT_CLUSTER_GROUP_TEMPLATE);
        boolean tlsValidation = parseBoolean(config.get(API_TLS_VALIDATE_KEY), true);
        String masked = maskCivilCode(civilCode);

        List<String> groups = new ArrayList<>();
        for (String offering : offerings) {
            String url = buildUserResourceRolesUrl(waldurUrl, offering, civilCode);
            WaldurHttpClient.Response response;
            try {
                response = fetcher.fetch(url, token, tlsValidation);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                LOGGER.infof("Waldur user_resource_roles offering=%s civil=%s status=interrupted groups=0", offering, masked);
                return new Lookup(null, "interrupted while asking offering " + offering);
            } catch (IllegalArgumentException e) {
                // Its message would carry the request URL, and with it the civil number.
                LOGGER.infof("Waldur user_resource_roles offering=%s civil=%s status=invalid-url groups=0", offering, masked);
                return new Lookup(null, "offering " + offering + ": invalid Waldur request URL");
            } catch (Exception e) {
                // Only the exception type: transport messages may echo the request URL.
                LOGGER.infof("Waldur user_resource_roles offering=%s civil=%s status=error groups=0", offering, masked);
                return new Lookup(null, "offering " + offering + ": " + e.getClass().getSimpleName());
            }
            if (response.statusCode() != 200) {
                LOGGER.infof("Waldur user_resource_roles offering=%s civil=%s status=%d groups=0",
                        offering, masked, response.statusCode());
                return new Lookup(null, "offering " + offering + ": HTTP " + response.statusCode(),
                        REFUSED_STATUSES.contains(response.statusCode()));
            }
            List<String> offeringGroups;
            try {
                offeringGroups = groupsFromJson(response.body(), projectTemplate, clusterTemplate);
            } catch (WaldurLookupException e) {
                LOGGER.infof("Waldur user_resource_roles offering=%s civil=%s status=%d groups=0 (unparseable)",
                        offering, masked, response.statusCode());
                return new Lookup(null, "offering " + offering + ": " + e.getMessage());
            }
            LOGGER.infof("Waldur user_resource_roles offering=%s civil=%s status=%d groups=%d",
                    offering, masked, response.statusCode(), offeringGroups.size());
            groups.addAll(offeringGroups);
        }
        return new Lookup(Collections.unmodifiableList(mergeClaim(null, groups)), null);
    }

    @SuppressWarnings("unchecked")
    static void writeClaim(IDToken token, String claimName, List<String> groups) {
        List<String> path = claimPath(claimName);
        Map<String, Object> node = token.getOtherClaims();
        for (int i = 0; i < path.size() - 1; i++) {
            Object child = node.get(path.get(i));
            if (!(child instanceof Map)) {
                child = new LinkedHashMap<String, Object>();
                node.put(path.get(i), child);
            }
            node = (Map<String, Object>) child;
        }
        String leaf = path.get(path.size() - 1);
        node.put(leaf, mergeClaim(node.get(leaf), groups));
    }

    /**
     * Whether the request is the interactive login: an authorization_code grant at the token endpoint,
     * or a token issued straight from the browser flow (implicit/hybrid, at the authorization endpoint
     * or a login-actions step). Everything else — refresh_token grants, userinfo, introspection, other
     * grants, unknown requests — is not, so an unknown request fails closed rather than dropping groups.
     */
    static boolean isLoginRequest(String path, String grantType) {
        String p = path == null ? "" : path;
        while (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        if (p.endsWith("/protocol/openid-connect/userinfo")) {
            return false;
        }
        if ("authorization_code".equals(grantType)) {
            return true;
        }
        return grantType == null
                && (p.endsWith("/protocol/openid-connect/auth") || p.contains("/login-actions/"));
    }

    static boolean isLoginRequest(KeycloakSession session) {
        String path = null;
        String grantType = null;
        try {
            KeycloakContext context = session.getContext();
            if (context != null) {
                if (context.getUri() != null) {
                    path = context.getUri().getPath();
                }
                HttpRequest request = context.getHttpRequest();
                if (request != null) {
                    if (path == null && request.getUri() != null) {
                        path = request.getUri().getPath();
                    }
                    MultivaluedMap<String, String> form = request.getDecodedFormParameters();
                    if (form != null) {
                        grantType = form.getFirst("grant_type");
                    }
                }
            }
        } catch (RuntimeException e) {
            // Unknown request shape: treat as non-login (fail closed for group drops).
        }
        return isLoginRequest(path, grantType);
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        return value == null || value.isNull() ? null : value.asText();
    }

    private static boolean isEmpty(String value) {
        return value == null || value.isEmpty();
    }

    private static String valueOr(String value, String fallback) {
        return value == null || value.isBlank() ? fallback : value.trim();
    }

    private static boolean parseBoolean(String value, boolean fallback) {
        return value == null || value.isBlank() ? fallback : Boolean.parseBoolean(value.trim());
    }

    public static ProtocolMapperModel create(
            String name,
            String url,
            String offeringUuids,
            String claimName,
            boolean accessToken,
            boolean idToken,
            boolean userInfo) {
        ProtocolMapperModel mapper = new ProtocolMapperModel();
        mapper.setName(name);
        mapper.setProtocolMapper(PROVIDER_ID);
        mapper.setProtocol(OIDCLoginProtocol.LOGIN_PROTOCOL);

        Map<String, String> config = new HashMap<>();
        config.put(API_URL_KEY, url);
        config.put(OFFERING_UUIDS_KEY, offeringUuids);
        config.put(TOKEN_ENV_KEY, DEFAULT_TOKEN_ENV);
        config.put(API_TLS_VALIDATE_KEY, "true");
        config.put(IDP_ALIAS_KEY, DEFAULT_IDP_ALIAS);
        config.put(PROJECT_GROUP_TEMPLATE_KEY, DEFAULT_PROJECT_GROUP_TEMPLATE);
        config.put(CLUSTER_GROUP_TEMPLATE_KEY, DEFAULT_CLUSTER_GROUP_TEMPLATE);
        config.put(FAIL_ON_REFRESH_ERROR_KEY, "true");
        config.put(CACHE_MAX_AGE_KEY, "0");
        config.put(ON_REFUSED_KEY, ON_REFUSED_FAIL_CLOSED);
        config.put(ALLOW_INSECURE_KEY, "false");
        config.put(OIDCAttributeMapperHelper.TOKEN_CLAIM_NAME, claimName);
        config.put(OIDCAttributeMapperHelper.INCLUDE_IN_ACCESS_TOKEN, Boolean.toString(accessToken));
        config.put(OIDCAttributeMapperHelper.INCLUDE_IN_ID_TOKEN, Boolean.toString(idToken));
        config.put(OIDCAttributeMapperHelper.INCLUDE_IN_USERINFO, Boolean.toString(userInfo));
        mapper.setConfig(config);
        return mapper;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return configProperties;
    }

    @Override
    public String getDisplayCategory() {
        return TOKEN_MAPPER_CATEGORY;
    }

    @Override
    public String getDisplayType() {
        return "Waldur resource roles mapper";
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getHelpText() {
        return "Adds group names for the user's Waldur resource and resource-project roles to a list claim (for Rancher: roles)";
    }
}

package org.waldur.keycloak.mapper;

import org.junit.jupiter.api.Test;
import org.keycloak.representations.IDToken;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.DEFAULT_CLUSTER_GROUP_TEMPLATE;
import static org.waldur.keycloak.mapper.WaldurOIDCResourceRolesMapper.DEFAULT_PROJECT_GROUP_TEMPLATE;

class ResourceRolesMapperTest {

    private static final String BASE_URL = "https://waldur.example.com/api/";
    private static final String RP_UUID = "3f2a9c1e7b6d4e0f8a1b2c3d4e5f6a7b";
    private static final String RESOURCE_UUID = "9b1e0c2d3f4a4b5c8d6e7f8091a2b3c4";

    @Test
    void buildsUserResourceRolesUrl() {
        assertEquals(
                "https://waldur.example.com/api/marketplace-provider-offerings/abc123/user_resource_roles/?civil_number=EE38001010001",
                WaldurOIDCResourceRolesMapper.buildUserResourceRolesUrl(BASE_URL, "abc123", "EE38001010001"));
    }

    @Test
    void encodesCivilNumberAndOffering() {
        String url = WaldurOIDCResourceRolesMapper.buildUserResourceRolesUrl(BASE_URL, "a/b", "EE 1&x=2");
        assertEquals(
                "https://waldur.example.com/api/marketplace-provider-offerings/a%2Fb/user_resource_roles/?civil_number=EE+1%26x%3D2",
                url);
    }

    @Test
    void parsesCommaSeparatedOfferings() {
        assertEquals(List.of("a", "b"), WaldurOIDCResourceRolesMapper.parseOfferingUuids(" a, ,b,a "));
        assertEquals(List.of(), WaldurOIDCResourceRolesMapper.parseOfferingUuids(null));
    }

    // Expected strings were produced by the site agent's render_group_name
    // (waldur_site_agent_rancher_kc_crd.translator) for the same inputs.
    @Test
    void projectTemplateMatchesAgent() {
        assertEquals("c_c-m-glwxdksp_3f2a9c1e7b6d4e0f8a1b2c3d4e5f6a7b_project_member",
                WaldurOIDCResourceRolesMapper.renderGroupName(
                        DEFAULT_PROJECT_GROUP_TEMPLATE, "c-m-glwxdksp", "project_member", RP_UUID, RESOURCE_UUID));
    }

    @Test
    void clusterTemplateMatchesAgent_noLowercasing() {
        assertEquals("c_c-m-glwxdksp_" + RESOURCE_UUID + "_cluster_Cluster Admin",
                WaldurOIDCResourceRolesMapper.renderGroupName(
                        DEFAULT_CLUSTER_GROUP_TEMPLATE, "c-m-glwxdksp", "Cluster Admin", "", RESOURCE_UUID));
    }

    @Test
    void clusterTemplateDefaultMatchesAgentDefault() {
        assertEquals("c_${cluster_id}_${resource_uuid}_cluster_${role_name}", DEFAULT_CLUSTER_GROUP_TEMPLATE);
        assertEquals("c_${cluster_id}_${rp_uuid}_${role_name}", DEFAULT_PROJECT_GROUP_TEMPLATE);
    }

    @Test
    void resourceUuidIsRenderedAs32Hex() {
        String dashed = "9B1E0C2D-3F4A-4B5C-8D6E-7F8091A2B3C4";
        assertEquals("c_c-1_" + RESOURCE_UUID + "_cluster_admin",
                WaldurOIDCResourceRolesMapper.renderGroupName(DEFAULT_CLUSTER_GROUP_TEMPLATE, "c-1", "admin", "", dashed));
        // The old agent default without the resource UUID still renders.
        assertEquals("c_c-1_cluster_admin",
                WaldurOIDCResourceRolesMapper.renderGroupName("c_${cluster_id}_cluster_${role_name}", "c-1", "admin", "", null));
        // A template that needs the resource UUID skips entries without it.
        assertNull(WaldurOIDCResourceRolesMapper.renderGroupName(DEFAULT_CLUSTER_GROUP_TEMPLATE, "c-1", "admin", "", null));
    }

    @Test
    void safeSubstituteSemanticsMatchAgent() {
        assertEquals("C-ABC-3f2a9c1e/Owner $x ${unknown} $ end",
                WaldurOIDCResourceRolesMapper.renderGroupName(
                        "$cluster_id-${rp_uuid_short}/$role_name $$x ${unknown} $ end", "C-ABC", "Owner", RP_UUID, RESOURCE_UUID));
    }

    @Test
    void skipsWhenRequiredVariableEmptyOrUnsupported() {
        assertNull(WaldurOIDCResourceRolesMapper.renderGroupName(DEFAULT_PROJECT_GROUP_TEMPLATE, "c-1", "admin", "", RESOURCE_UUID));
        assertNull(WaldurOIDCResourceRolesMapper.renderGroupName(DEFAULT_CLUSTER_GROUP_TEMPLATE, "", "admin", "", RESOURCE_UUID));
        assertNull(WaldurOIDCResourceRolesMapper.renderGroupName(DEFAULT_CLUSTER_GROUP_TEMPLATE, "c-1", null, "", RESOURCE_UUID));
        assertNull(WaldurOIDCResourceRolesMapper.renderGroupName(
                "c_${cluster_id}_${customer_slug}_${role_name}", "c-1", "admin", RP_UUID, RESOURCE_UUID));
        assertNull(WaldurOIDCResourceRolesMapper.renderGroupName(
                "${cluster_id}_${role_name}", "c-1", "x".repeat(260), "", RESOURCE_UUID));
    }

    @Test
    void jsonToGroups_skipsIncompleteEntries() throws Exception {
        String body = "["
                + "{\"scope_type\":\"resource\",\"role_name\":\"admin\",\"resource_uuid\":\"" + RESOURCE_UUID + "\","
                + "\"resource_backend_id\":\"c-m-1\",\"resource_project_uuid\":null,\"resource_project_backend_id\":null},"
                + "{\"scope_type\":\"resource_project\",\"role_name\":\"member\",\"resource_uuid\":\"" + RESOURCE_UUID + "\","
                + "\"resource_backend_id\":\"c-m-1\",\"resource_project_uuid\":\"" + RP_UUID + "\",\"resource_project_backend_id\":\"p-1\"},"
                // resource_project without an RP uuid
                + "{\"scope_type\":\"resource_project\",\"role_name\":\"member\",\"resource_backend_id\":\"c-m-1\",\"resource_project_uuid\":null},"
                // resource without a backend id (cluster not provisioned yet)
                + "{\"scope_type\":\"resource\",\"role_name\":\"admin\",\"resource_uuid\":\"" + RESOURCE_UUID + "\",\"resource_backend_id\":\"\"},"
                // resource without a resource UUID, which the default cluster template needs
                + "{\"scope_type\":\"resource\",\"role_name\":\"admin\",\"resource_backend_id\":\"c-m-1\"},"
                // unknown scope
                + "{\"scope_type\":\"customer\",\"role_name\":\"owner\",\"resource_backend_id\":\"c-m-1\"}"
                + "]";
        assertEquals(
                List.of("c_c-m-1_" + RESOURCE_UUID + "_cluster_admin", "c_c-m-1_" + RP_UUID + "_member"),
                WaldurOIDCResourceRolesMapper.groupsFromJson(body, DEFAULT_PROJECT_GROUP_TEMPLATE, DEFAULT_CLUSTER_GROUP_TEMPLATE));
    }

    @Test
    void jsonToGroups_emptyListAndErrors() throws Exception {
        assertEquals(List.of(), WaldurOIDCResourceRolesMapper.groupsFromJson(
                "[]", DEFAULT_PROJECT_GROUP_TEMPLATE, DEFAULT_CLUSTER_GROUP_TEMPLATE));
        assertThrows(WaldurOIDCResourceRolesMapper.WaldurLookupException.class,
                () -> WaldurOIDCResourceRolesMapper.groupsFromJson(
                        "{\"detail\":\"x\"}", DEFAULT_PROJECT_GROUP_TEMPLATE, DEFAULT_CLUSTER_GROUP_TEMPLATE));
        assertThrows(WaldurOIDCResourceRolesMapper.WaldurLookupException.class,
                () -> WaldurOIDCResourceRolesMapper.groupsFromJson(
                        "<html>", DEFAULT_PROJECT_GROUP_TEMPLATE, DEFAULT_CLUSTER_GROUP_TEMPLATE));
    }

    @Test
    void mergeClaim_keepsExistingAndDedupes() {
        assertEquals(List.of("a", "b", "c"),
                WaldurOIDCResourceRolesMapper.mergeClaim(List.of("a", "b"), List.of("b", "c", "c")));
        assertEquals(List.of("x", "y"), WaldurOIDCResourceRolesMapper.mergeClaim("x", List.of("y")));
        assertEquals(List.of("y"), WaldurOIDCResourceRolesMapper.mergeClaim(null, List.of("y")));
    }

    @Test
    void writeClaim_mergesIntoTokenIncludingNestedPath() {
        IDToken token = new IDToken();
        token.getOtherClaims().put("roles", List.of("existing"));
        WaldurOIDCResourceRolesMapper.writeClaim(token, "roles", List.of("existing", "g1"));
        assertEquals(List.of("existing", "g1"), token.getOtherClaims().get("roles"));

        WaldurOIDCResourceRolesMapper.writeClaim(token, "waldur.groups", List.of("g1"));
        assertEquals(Map.of("groups", List.of("g1")), token.getOtherClaims().get("waldur"));

        WaldurOIDCResourceRolesMapper.writeClaim(token, "a\\.b", List.of());
        assertEquals(List.of(), token.getOtherClaims().get("a.b"));
    }

    @Test
    void masksCivilCode() {
        assertEquals("EE38…01", WaldurOIDCResourceRolesMapper.maskCivilCode("EE38001010001"));
        assertEquals("…", WaldurOIDCResourceRolesMapper.maskCivilCode("EE3800"));
        assertEquals("", WaldurOIDCResourceRolesMapper.maskCivilCode(null));
    }
}

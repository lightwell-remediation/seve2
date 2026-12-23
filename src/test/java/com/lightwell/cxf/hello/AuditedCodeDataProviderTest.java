package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** An authorization code must not be redeemable more than once (RFC 6749 §4.1.2). */
class AuditedCodeDataProviderTest {

    @Test
    void authorizationCodeMustNotBeUsableMoreThanOnce() throws Exception {
        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        Client client = new Client("test-client", "test-secret", true);
        client.setRedirectUris(List.of("http://localhost/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        provider.setClients(List.of(client));
        provider.init();

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setRedirectUri("http://localhost/callback");
        reg.setApprovedScope(List.of("read"));

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(reg);
        String code = grant.getCode();

        // First redemption must succeed.
        ServerAuthorizationCodeGrant first = provider.removeCodeGrant(code);
        assertThat(first).as("first redemption").isNotNull();

        // Second redemption must return null — the code is spent.
        ServerAuthorizationCodeGrant second = provider.removeCodeGrant(code);
        assertThat(second).as("second redemption of a spent code must return null").isNull();
    }
}

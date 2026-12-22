package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Verifies that an authorization code is invalidated after first redemption (RFC 6749 §4.1.2). */
class AuthorizationCodeReplayTest {

    @Test
    void authorizationCodeMustNotBeUsedMoreThanOnce() throws Exception {
        Client client = new Client("test-client", "test-secret", true);
        client.setRedirectUris(List.of("http://localhost/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));

        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        provider.setClients(List.of(client));
        provider.init();

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setRedirectUri("http://localhost/callback");
        reg.setApprovedScope(List.of("read"));

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(reg);
        String code = grant.getCode();

        // First redemption must succeed
        ServerAuthorizationCodeGrant first = provider.removeCodeGrant(code);
        assertThat(first).isNotNull();

        // Second redemption must return null – the code is consumed (RFC 6749 §4.1.2)
        ServerAuthorizationCodeGrant second = provider.removeCodeGrant(code);
        assertThat(second)
                .as("authorization code must not be usable more than once (RFC 6749 §4.1.2)")
                .isNull();
    }
}

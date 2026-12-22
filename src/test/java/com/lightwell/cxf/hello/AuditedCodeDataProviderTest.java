package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.common.UserSubject;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** States that an authorization code issued by AuditedCodeDataProvider may be redeemed at most once. */
class AuditedCodeDataProviderTest {

    @Test
    void authorizationCodeMustNotBeUsedMoreThanOnce() throws Exception {
        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        Client client = new Client("test-client", "test-secret", true);
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        provider.setClients(List.of(client));
        provider.init();

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setApprovedScope(List.of("read"));
        reg.setSubject(new UserSubject("testuser"));

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(reg);
        String code = grant.getCode();

        // First redemption must succeed
        ServerAuthorizationCodeGrant firstRedemption = provider.removeCodeGrant(code);
        assertThat(firstRedemption).isNotNull();

        // RFC 6749 §4.1.2: the authorization code MUST NOT be used more than once
        ServerAuthorizationCodeGrant secondRedemption = provider.removeCodeGrant(code);
        assertThat(secondRedemption).isNull();
    }
}

package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.common.UserSubject;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Verifies that an authorization code is invalidated after its first redemption. */
class AuditedCodeDataProviderTest {

    /** Builds a provider pre-loaded with one registered client. */
    private AuditedCodeDataProvider providerWithClient(Client client) {
        AuditedCodeDataProvider p = new AuditedCodeDataProvider();
        p.setClients(List.of(client));
        p.init();
        return p;
    }

    private Client testClient() {
        Client client = new Client("test-client", "test-secret", true);
        client.setRedirectUris(List.of("http://localhost/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        return client;
    }

    private AuthorizationCodeRegistration registration(Client client) {
        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setRequestedScope(List.of("read"));
        reg.setApprovedScope(List.of("read"));
        reg.setSubject(new UserSubject("alice"));
        reg.setRedirectUri("http://localhost/callback");
        return reg;
    }

    @Test
    void authorizationCodeMustNotBeRedeemableMoreThanOnce() throws Exception {
        Client client = new Client("test-client", "test-secret", true);
        client.setRedirectUris(List.of("http://localhost/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));

        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        provider.setClients(List.of(client));
        provider.init();

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setRequestedScope(List.of("read"));
        reg.setApprovedScope(List.of("read"));
        reg.setSubject(new UserSubject("alice"));
        reg.setRedirectUri("http://localhost/callback");

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(reg);
        String code = grant.getCode();

        // First redemption must succeed.
        assertThat(provider.removeCodeGrant(code))
                .as("first redemption of a valid authorization code")
                .isNotNull();

        // RFC 6749 §4.1.2: the authorization code MUST NOT be used more than once.
        assertThat(provider.removeCodeGrant(code))
                .as("authorization code must be invalid after first redemption")
                .isNull();
    }

    @Test
    void redeemedCodeIsRecordedInAuditTrail() throws Exception {
        Client client = testClient();
        AuditedCodeDataProvider provider = providerWithClient(client);

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(registration(client));
        String code = grant.getCode();

        assertThat(provider.auditedCodeCount())
                .as("audit count before any redemption")
                .isZero();

        provider.removeCodeGrant(code);

        assertThat(provider.auditedCodeCount())
                .as("audit count after one redemption")
                .isEqualTo(1);

        // A second (invalid) redemption must not increase the audit count.
        provider.removeCodeGrant(code);

        assertThat(provider.auditedCodeCount())
                .as("audit count must not grow on a replay attempt")
                .isEqualTo(1);
    }
}

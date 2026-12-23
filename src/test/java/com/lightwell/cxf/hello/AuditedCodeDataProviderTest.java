package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** States that an authorization code may be redeemed at most once. */
class AuditedCodeDataProviderTest {

    /** Shared helper: a fully-configured provider ready for use. */
    private AuditedCodeDataProvider buildProvider() throws Exception {
        Client client = new Client("test-client", "test-secret", true);
        client.setRedirectUris(List.of("http://localhost/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        AuditedCodeDataProvider p = new AuditedCodeDataProvider();
        p.setClients(List.of(client));
        p.init();
        return p;
    }

    @Test
    void authorizationCodeMayNotBeRedeemedMoreThanOnce() throws Exception {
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
        assertThat(first).as("first redemption must return the grant").isNotNull();

        // RFC 6749 §4.1.2: the authorization code MUST NOT be used more than once
        ServerAuthorizationCodeGrant second = provider.removeCodeGrant(code);
        assertThat(second).as("authorization code must not be redeemable a second time").isNull();
    }

    @Test
    void successfulRedemptionIsRecordedInAuditTrail() throws Exception {
        AuditedCodeDataProvider provider = buildProvider();
        Client client = provider.getClient("test-client");

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setRedirectUri("http://localhost/callback");
        reg.setApprovedScope(List.of("read"));

        String code = provider.createCodeGrant(reg).getCode();
        assertThat(provider.auditedCodeCount()).as("no codes redeemed yet").isEqualTo(0);

        provider.removeCodeGrant(code);
        assertThat(provider.auditedCodeCount()).as("one redemption recorded in audit trail").isEqualTo(1);
    }

    @Test
    void alreadyAuditedCodeIsRejectedBeforeSuperIsCalled() throws Exception {
        // A second removeCodeGrant call must return null regardless of whether
        // the underlying provider would decode the token again.
        AuditedCodeDataProvider provider = buildProvider();
        Client client = provider.getClient("test-client");

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setRedirectUri("http://localhost/callback");
        reg.setApprovedScope(List.of("read"));

        String code = provider.createCodeGrant(reg).getCode();
        provider.removeCodeGrant(code);  // first — succeeds

        // Repeated attempts beyond the first must all return null
        assertThat(provider.removeCodeGrant(code)).isNull();
        assertThat(provider.removeCodeGrant(code)).isNull();
        // Audit trail must not grow from failed redemption attempts
        assertThat(provider.auditedCodeCount()).isEqualTo(1);
    }
}

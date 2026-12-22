package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.apache.cxf.rs.security.oauth2.common.UserSubject;
import org.apache.cxf.rs.security.oauth2.grants.code.AuthorizationCodeRegistration;
import org.apache.cxf.rs.security.oauth2.grants.code.ServerAuthorizationCodeGrant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** States that AuditedCodeDataProvider records every redeemed code in its audit trail. */
class AuditedCodeDataProviderAuditTrailTest {

    @Test
    void redeemedCodeIsRecordedInAuditTrail() throws Exception {
        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        Client client = new Client("audit-client", "audit-secret", true);
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        provider.setClients(List.of(client));
        provider.init();

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setApprovedScope(List.of("read"));
        reg.setSubject(new UserSubject("audituser"));

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(reg);

        assertThat(provider.auditedCodeCount()).isZero();

        provider.removeCodeGrant(grant.getCode());

        // The redeemed code must appear in the audit trail.
        assertThat(provider.auditedCodeCount()).isEqualTo(1);
    }

    @Test
    void secondRedemptionAttemptDoesNotDuplicateAuditEntry() throws Exception {
        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        Client client = new Client("audit-client2", "audit-secret2", true);
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        provider.setClients(List.of(client));
        provider.init();

        AuthorizationCodeRegistration reg = new AuthorizationCodeRegistration();
        reg.setClient(client);
        reg.setApprovedScope(List.of("read"));
        reg.setSubject(new UserSubject("audituser2"));

        ServerAuthorizationCodeGrant grant = provider.createCodeGrant(reg);
        provider.removeCodeGrant(grant.getCode());
        provider.removeCodeGrant(grant.getCode());

        // A second (invalid) redemption attempt must not alter the audit count.
        assertThat(provider.auditedCodeCount()).isEqualTo(1);
    }
}

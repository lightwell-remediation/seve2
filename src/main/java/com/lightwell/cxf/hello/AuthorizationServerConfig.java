package com.lightwell.cxf.hello;

import java.util.List;

import org.apache.cxf.rs.security.oauth2.common.Client;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * The authorization-code side of the sample.
 *
 * <p>Registers a single client and issues and redeems authorization codes for
 * it through {@link AuditedCodeDataProvider}.
 */
@Configuration
public class AuthorizationServerConfig {

    /** The single client this sample issues codes to. */
    @Bean
    public Client demoClient(@Value("${hello.oauth.client-id:hello-world-client}") String clientId,
                             @Value("${hello.oauth.client-secret:hello-world-secret}") String clientSecret) {
        Client client = new Client(clientId, clientSecret, true);
        client.setRedirectUris(List.of("http://localhost:8080/callback"));
        client.setAllowedGrantTypes(List.of("authorization_code"));
        client.setRegisteredScopes(List.of("read"));
        return client;
    }

    @Bean
    public AuditedCodeDataProvider codeDataProvider(Client demoClient) {
        AuditedCodeDataProvider provider = new AuditedCodeDataProvider();
        provider.setClients(List.of(demoClient));
        provider.init();
        return provider;
    }
}

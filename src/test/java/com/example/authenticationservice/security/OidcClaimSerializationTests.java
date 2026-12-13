package com.example.authenticationservice.security;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class OidcClaimSerializationTests {
    @Test
    void accessTokenClaimsUseStandardListTypesForPersistentAuthorization() {
        JwtEncodingContext context = mock(JwtEncodingContext.class);
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder();
        when(context.getTokenType()).thenReturn(OAuth2TokenType.ACCESS_TOKEN);
        when(context.getClaims()).thenReturn(claims);
        when(context.getPrincipal()).thenReturn(new UsernamePasswordAuthenticationToken(
                "operator@example.test", "unused", List.of(new SimpleGrantedAuthority("ROLE_USER"))));

        new SpringSecurityConfigs().rolesTokenCustomizer("platform-api").customize(context);

        assertThat((Object) claims.build().getClaim("roles")).isInstanceOf(ArrayList.class);
        assertThat(claims.build().getAudience()).isInstanceOf(ArrayList.class);
    }
}

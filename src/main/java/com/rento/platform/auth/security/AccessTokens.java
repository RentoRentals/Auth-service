package com.rento.platform.auth.security;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.rento.platform.auth.domain.Identity;
import com.rento.platform.auth.domain.Role;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@RestController
public class AccessTokens {
    private final JwtEncoder encoder;
    private final RSAKey key;
    private final String issuer;
    private final String audience;

    public AccessTokens(JwtEncoder encoder, RSAKey key, @Value("${rento.auth.issuer}") String issuer,
                        @Value("${rento.auth.audience}") String audience) {
        this.encoder = encoder;
        this.key = key;
        this.issuer = issuer;
        this.audience = audience;
    }

    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> publicKeys() {
        return new JWKSet(key.toPublicJWK()).toJSONObject();
    }

    public Jwt issue(Identity identity, Role role, Instant now) {
        String authority = role == Role.ADMIN ? "PLATFORM_ADMIN" : role.name();
        var claims = JwtClaimsSet.builder().issuer(issuer).audience(List.of(audience))
                .subject(identity.userId().toString()).issuedAt(now).expiresAt(now.plusSeconds(900))
                .claim("role", role.name()).claim("realm_access", Map.of("roles", List.of(authority)));
        if (role == Role.DEALER) {
            claims.claim("phone_number", identity.phoneE164()).claim("phone_number_verified", true);
        }
        var header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(key.getKeyID()).build();
        return encoder.encode(JwtEncoderParameters.from(header, claims.build()));
    }
}

package com.rento.platform.auth.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.security.oauth2.jwt.JwtAudienceValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.List;

@Configuration
public class TokenConfiguration {
    @Bean
    RSAKey signingKey(@Value("${RENTO_JWT_PRIVATE_KEY:}") String encoded, Environment environment)
            throws GeneralSecurityException, JOSEException {
        RSAPrivateCrtKey key;
        KeyFactory factory = KeyFactory.getInstance("RSA");
        if (encoded.isBlank() && List.of(environment.getActiveProfiles()).equals(List.of("local"))) {
            var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            key = (RSAPrivateCrtKey) generator.generateKeyPair().getPrivate();
        } else {
            if (encoded.isBlank()) {
                throw new IllegalStateException("Set RENTO_JWT_PRIVATE_KEY to a Base64 PKCS#8 RSA private key.");
            }
            key = (RSAPrivateCrtKey) factory.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(encoded)));
        }
        var spec = new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent());
        var publicKey = (RSAPublicKey) factory.generatePublic(spec);
        return new RSAKey.Builder(publicKey).privateKey(key).keyIDFromThumbprint().build();
    }

    @Bean
    JwtEncoder encoder(RSAKey key) {
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key)));
    }

    @Bean
    JwtDecoder decoder(RSAKey key, @Value("${rento.auth.issuer}") String issuer,
                       @Value("${rento.auth.audience}") String audience) throws JOSEException {
        var decoder = NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey()).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(
                new JwtIssuerValidator(issuer), new JwtAudienceValidator(audience)));
        return decoder;
    }
}

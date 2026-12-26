package com.rento.platform.auth.otp;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.Base64;

@Configuration
public class OtpConfiguration {
    @Bean
    Clock otpClock() {
        return Clock.systemUTC();
    }

    @Bean
    @Profile("local")
    LocalOtpDelivery localOtpDelivery(Environment environment, Clock otpClock) {
        if (!localOnly(environment)) {
            throw new IllegalStateException("Mock OTP delivery requires the local profile alone.");
        }
        return new LocalOtpDelivery(otpClock);
    }

    @Bean
    SecretKey otpHashKey(Environment environment,
                         @Value("${RENTO_OTP_HMAC_KEY:}") String encodedKey) throws NoSuchAlgorithmException {
        if (encodedKey.isBlank() && localOnly(environment)) {
            return KeyGenerator.getInstance("HmacSHA256").generateKey();
        }
        byte[] key = Base64.getDecoder().decode(encodedKey);
        if (key.length < 32) {
            throw new IllegalStateException("RENTO_OTP_HMAC_KEY must decode to at least 32 bytes.");
        }
        return new SecretKeySpec(key, "HmacSHA256");
    }

    private boolean localOnly(Environment environment) {
        String[] profiles = environment.getActiveProfiles();
        return profiles.length == 1 && "local".equals(profiles[0]);
    }
}

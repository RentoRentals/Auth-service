package com.rento.platform.auth.otp;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.BeanCreationException;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.mock.env.MockEnvironment;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OtpConfigurationTest {
    @Test
    void localProfileProvidesMockAndEphemeralKey() {
        try (var context = configuredContext("local")) {
            context.refresh();
            assertThat(context.getBean(OtpDelivery.class)).isInstanceOf(LocalOtpDelivery.class);
            assertThat(context.getBean(SecretKey.class).getEncoded()).hasSizeGreaterThanOrEqualTo(32);
        }
    }

    @Test
    void mixedProfilesCannotEnableMock() throws Exception {
        try (var context = configuredContext("local", "prod")) {
            supplyKey(context);
            assertThatThrownBy(context::refresh).isInstanceOf(BeanCreationException.class)
                    .hasRootCauseMessage("Mock OTP delivery requires the local profile alone.");
        }
    }

    @Test
    void productionUsesConfiguredKeyAndProvidesNoMock() throws Exception {
        try (var context = configuredContext("prod")) {
            byte[] key = supplyKey(context);
            context.refresh();
            assertThat(context.getBeansOfType(OtpDelivery.class)).isEmpty();
            assertThat(context.getBean(SecretKey.class).getEncoded()).isEqualTo(key);
        }
    }

    @Test
    void missingSecretOutsideLocalFailsClosed() {
        try (var context = configuredContext("prod")) {
            assertThatThrownBy(context::refresh).isInstanceOf(BeanCreationException.class)
                    .hasRootCauseMessage("RENTO_OTP_HMAC_KEY must decode to at least 32 bytes.");
        }
    }

    private static AnnotationConfigApplicationContext configuredContext(String... profiles) {
        var environment = new MockEnvironment();
        environment.setActiveProfiles(profiles);
        var context = new AnnotationConfigApplicationContext();
        context.setEnvironment(environment);
        context.register(OtpConfiguration.class);
        return context;
    }

    private static byte[] supplyKey(AnnotationConfigApplicationContext context) throws Exception {
        byte[] key = KeyGenerator.getInstance("HmacSHA256").generateKey().getEncoded();
        var environment = (MockEnvironment) context.getEnvironment();
        environment.setProperty("RENTO_OTP_HMAC_KEY", Base64.getEncoder().encodeToString(key));
        return key;
    }
}

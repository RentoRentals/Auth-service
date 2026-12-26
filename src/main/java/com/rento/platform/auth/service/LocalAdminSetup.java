package com.rento.platform.auth.service;

import com.rento.platform.auth.domain.Identity;
import com.rento.platform.auth.domain.Role;
import com.rento.platform.auth.repository.IdentityRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.UUID;

@Component
@Profile("local")
class LocalAdminSetup implements ApplicationRunner {
    private final Environment environment;
    private final IdentityRepository identities;
    private final PasswordEncoder passwords;
    private final Clock clock;

    LocalAdminSetup(Environment environment, IdentityRepository identities, PasswordEncoder passwords, Clock clock) {
        this.environment = environment;
        this.identities = identities;
        this.passwords = passwords;
        this.clock = clock;
    }

    @Override
    public void run(ApplicationArguments args) {
        String email = environment.getProperty("RENTO_LOCAL_ADMIN_EMAIL", "").strip();
        String password = environment.getProperty("RENTO_LOCAL_ADMIN_PASSWORD", "");
        if (email.isEmpty() && password.isEmpty()) {
            return;
        }
        if (environment.getActiveProfiles().length != 1 || !email.matches("[^\\s@]+@[^\\s@]+")
                || email.length() > 320 || password.isBlank() || password.getBytes(StandardCharsets.UTF_8).length > 72) {
            throw new IllegalStateException("Check the local admin email and password configuration.");
        }
        if (identities.findByEmail(email).isEmpty()) {
            var admin = new Identity(UUID.randomUUID(), null, email, passwords.encode(password), clock.instant());
            identities.insert(admin, Role.ADMIN);
        }
    }
}

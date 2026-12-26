package com.rento.platform.auth.service;

import com.rento.platform.auth.domain.Identity;
import com.rento.platform.auth.domain.OtpChallenge.Purpose;
import com.rento.platform.auth.domain.RefreshSession;
import com.rento.platform.auth.domain.Role;
import com.rento.platform.auth.otp.OtpService;
import com.rento.platform.auth.repository.IdentityRepository;
import com.rento.platform.auth.repository.RefreshSessionRepository;
import com.rento.platform.auth.security.AccessTokens;
import com.rento.platform.foundation.api.ApiException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

@Service
public class AuthService {
    private final IdentityRepository identities;
    private final RefreshSessionRepository sessions;
    private final OtpService otp;
    private final PasswordEncoder passwords;
    private final AccessTokens tokens;
    private final DealerClient dealer;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public AuthService(IdentityRepository identities, RefreshSessionRepository sessions, OtpService otp,
                       PasswordEncoder passwords, AccessTokens tokens, DealerClient dealer, Clock clock) {
        this.identities = identities;
        this.sessions = sessions;
        this.otp = otp;
        this.passwords = passwords;
        this.tokens = tokens;
        this.dealer = dealer;
        this.clock = clock;
    }

    public record User(UUID userId, Role role, String phone, String email, DealerClient.Onboarding onboarding) {}

    public record Login(User user, String accessToken, Instant expiresAt, String refreshToken, Instant refreshExpiresAt) {
        @Override
        public String toString() {
            return "Login[userId=" + user.userId() + "]";
        }
    }

    public OtpService.Receipt request(String phone, Purpose purpose) {
        boolean registered = identities.findByPhone(phone).filter(this::isDealer).isPresent();
        if (purpose == Purpose.SIGNUP && registered) {
            throw duplicate();
        }
        if (purpose == Purpose.SIGNIN && !registered) {
            throw new ApiException(HttpStatus.NOT_FOUND, "SIGNUP_REQUIRED", "Sign up before signing in.");
        }
        return otp.request(phone, Role.DEALER, purpose);
    }

    public Login verify(UUID challengeId, String code, Purpose purpose) {
        String phone = otp.verify(challengeId, Role.DEALER, purpose, code).phoneE164();
        var existing = identities.findByPhone(phone);
        if (purpose == Purpose.SIGNIN) {
            return login(existing.filter(this::isDealer).orElseThrow(AuthService::unauthorized), Role.DEALER);
        }
        Identity user = existing.orElseGet(() -> new Identity(UUID.randomUUID(), phone, null, null, clock.instant()));
        try {
            if (existing.isEmpty()) {
                identities.insert(user, Role.DEALER);
            } else {
                identities.addRole(user.userId(), Role.DEALER);
            }
        } catch (DuplicateKeyException conflict) {
            throw duplicate();
        }
        return login(user, Role.DEALER);
    }

    private boolean isDealer(Identity identity) {
        return identities.findRoles(identity.userId()).contains(Role.DEALER);
    }

    public Login adminLogin(String email, String password) {
        var admin = identities.findByEmail(email)
                .filter(user -> user.passwordHash() != null && identities.findRoles(user.userId()).contains(Role.ADMIN))
                .filter(user -> passwords.matches(password, user.passwordHash()))
                .orElseThrow(AuthService::unauthorized);
        return login(admin, Role.ADMIN);
    }

    private Login login(Identity identity, Role role) {
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Jwt jwt = tokens.issue(identity, role, now);
        User user = user(identity, role, jwt);
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String refresh = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Instant expiry = now.plus(7, ChronoUnit.DAYS);
        UUID id = UUID.randomUUID();
        sessions.insert(new RefreshSession(id, identity.userId(), role, id, hash(refresh), now, expiry, null));
        return new Login(user, jwt.getTokenValue(), jwt.getExpiresAt(), refresh, expiry);
    }

    public Login refresh(String refresh) {
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        var session = sessions.findByTokenHash(hash(refresh))
                .filter(value -> value.revokedAt() == null && now.isBefore(value.expiresAt()))
                .orElseThrow(AuthService::unauthorized);
        var identity = authorized(session.userId(), session.role());
        var jwt = tokens.issue(identity, session.role(), now);
        return new Login(user(identity, session.role(), jwt), jwt.getTokenValue(), jwt.getExpiresAt(),
                refresh, session.expiresAt());
    }

    public void logout(String refresh) {
        sessions.revoke(hash(refresh), clock.instant());
    }

    public User current(Jwt jwt) {
        Role role = Role.valueOf(jwt.getClaimAsString("role"));
        return user(authorized(UUID.fromString(jwt.getSubject()), role), role, jwt);
    }

    private Identity authorized(UUID id, Role role) {
        if ((role != Role.DEALER && role != Role.ADMIN) || !identities.findRoles(id).contains(role)) {
            throw unauthorized();
        }
        return identities.findByUserId(id).orElseThrow(AuthService::unauthorized);
    }

    private User user(Identity identity, Role role, Jwt jwt) {
        if (role == Role.DEALER) {
            return new User(identity.userId(), role, identity.phoneE164(), null, dealer.ensureProfile(jwt.getTokenValue()));
        }
        return new User(identity.userId(), role, null, identity.email(), null);
    }

    private static String hash(String refresh) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(refresh.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static ApiException duplicate() {
        return new ApiException(HttpStatus.CONFLICT, "ACCOUNT_EXISTS", "Dealer account already exists. Sign in instead.");
    }

    private static ApiException unauthorized() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Invalid credentials or expired session.");
    }
}

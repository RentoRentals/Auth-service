package com.rento.platform.auth.otp;

import com.rento.platform.auth.domain.OtpChallenge;
import com.rento.platform.auth.domain.OtpChallenge.Purpose;
import com.rento.platform.auth.domain.Role;
import com.rento.platform.auth.repository.OtpChallengeRepository;
import com.rento.platform.auth.repository.OtpChallengeRepository.PhoneState;
import com.rento.platform.foundation.api.ApiException;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.Locale;
import java.util.UUID;

@Service
public class OtpService {
    private static final Duration LIFETIME = Duration.ofMinutes(5);
    private static final Duration COOLDOWN = Duration.ofSeconds(30);
    private static final Duration REQUEST_WINDOW = Duration.ofMinutes(15);
    private static final Duration LOCKOUT = Duration.ofMinutes(15);
    private static final int MAX_REQUESTS = 5;
    private static final int MAX_FAILURES = 5;

    private final SecureRandom random = new SecureRandom();
    private final OtpChallengeRepository challenges;
    private final OtpDelivery delivery;
    private final SecretKey key;
    private final Clock clock;
    private final TransactionTemplate transaction;

    public OtpService(OtpChallengeRepository challenges, OtpDelivery delivery,
                      @Qualifier("otpHashKey") SecretKey key, Clock clock, PlatformTransactionManager manager) {
        this.challenges = challenges;
        this.delivery = delivery;
        this.key = key;
        this.clock = clock;
        this.transaction = new TransactionTemplate(manager);
        transaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public record Receipt(UUID challengeId, Instant expiresAt, Instant resendAt) {}

    public record VerifiedMobile(String phoneE164, Role role, Purpose purpose) {}

    public Receipt request(String phone, Role role, Purpose purpose) {
        if (phone == null || !phone.matches("[+][1-9][0-9]{7,14}") || purpose == null
                || (role != Role.DEALER && role != Role.CUSTOMER)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_OTP_REQUEST", "Invalid mobile OTP request.");
        }
        String code = String.format(Locale.ROOT, "%06d", random.nextInt(1_000_000));
        OtpChallenge challenge = transaction.execute(status -> reserve(phone, role, purpose, code));

        // Keep provider I/O outside the database lock. Failed sends still count towards the request limit.
        try {
            delivery.send(phone, code, challenge.expiresAt());
        } catch (RuntimeException failure) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "OTP_DELIVERY_FAILED", "Unable to send the code.");
        }
        transaction.executeWithoutResult(status -> {
            PhoneState state = challenges.lockPhone(phone);
            Instant now = now();
            checkLockout(state, now);
            if (!now.isBefore(challenge.expiresAt()) || !challenges.activateLatest(challenge)) {
                throw invalidCode();
            }
        });
        return new Receipt(challenge.id(), challenge.expiresAt(), challenge.createdAt().plus(COOLDOWN));
    }

    private OtpChallenge reserve(String phone, Role role, Purpose purpose, String code) {
        PhoneState state = challenges.lockPhone(phone);
        Instant now = now();
        checkLockout(state, now);
        var recent = challenges.recentRequests(phone, now.minus(REQUEST_WINDOW), MAX_REQUESTS);
        if (recent.size() >= MAX_REQUESTS) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_RATE_LIMIT", "Too many code requests.");
        }
        if (!recent.isEmpty() && now.isBefore(recent.getFirst().plus(COOLDOWN))) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_COOLDOWN", "Wait before requesting another code.");
        }
        UUID id = UUID.randomUUID();
        var challenge = new OtpChallenge(id, phone, role, purpose, hash(id, code), 0, now, now.plus(LIFETIME), null);
        challenges.insert(challenge);
        return challenge;
    }

    public VerifiedMobile verify(UUID id, Role role, Purpose purpose, String code) {
        if (id == null || code == null || !code.matches("[0-9]{6}")) {
            throw invalidCode();
        }
        // Commit failed attempt counters before reporting an incorrect code to the caller.
        VerifiedMobile verified = transaction.execute(status -> {
            PhoneState state = challenges.lockCurrentChallenge(id).orElseThrow(OtpService::invalidCode);
            OtpChallenge challenge = challenges.findById(id).orElseThrow(OtpService::invalidCode);
            Instant now = now();
            checkLockout(state, now);
            if (challenge.role() != role || challenge.purpose() != purpose || challenge.consumedAt() != null
                    || !now.isBefore(challenge.expiresAt()) || now.isBefore(challenge.createdAt())) {
                throw invalidCode();
            }
            if (!MessageDigest.isEqual(hash(id, code).getBytes(StandardCharsets.US_ASCII),
                    challenge.codeHash().getBytes(StandardCharsets.US_ASCII))) {
                challenges.recordFailure(challenge, recentFailures(state, now) + 1, now);
                return null;
            }
            challenges.consume(id, now);
            return new VerifiedMobile(challenge.phoneE164(), role, purpose);
        });
        if (verified == null) {
            throw invalidCode();
        }
        return verified;
    }

    private static int recentFailures(PhoneState state, Instant now) {
        if (state.lastFailedAt() == null || !now.isBefore(state.lastFailedAt().plus(LOCKOUT))) {
            return 0;
        }
        return state.failedAttempts();
    }

    private static void checkLockout(PhoneState state, Instant now) {
        if (recentFailures(state, now) >= MAX_FAILURES) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_LOCKED", "Too many incorrect attempts.");
        }
    }

    private static ApiException invalidCode() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_OTP", "The code is invalid or has expired.");
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    private String hash(UUID id, String code) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return HexFormat.of().formatHex(mac.doFinal((id + ":" + code).getBytes(StandardCharsets.US_ASCII)));
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Unable to protect OTP.", failure);
        }
    }
}

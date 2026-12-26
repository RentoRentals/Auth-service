package com.rento.platform.auth.otp;

import com.rento.platform.auth.AuthTestDatabase;
import com.rento.platform.auth.repository.OtpChallengeRepository;
import com.rento.platform.foundation.api.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;
import org.springframework.transaction.PlatformTransactionManager;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.rento.platform.auth.domain.OtpChallenge.Purpose.SIGNIN;
import static com.rento.platform.auth.domain.OtpChallenge.Purpose.SIGNUP;
import static com.rento.platform.auth.domain.Role.ADMIN;
import static com.rento.platform.auth.domain.Role.CUSTOMER;
import static com.rento.platform.auth.domain.Role.DEALER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringJUnitConfig(AuthTestDatabase.class)
class OtpServiceTest {
    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");

    @Autowired
    private OtpChallengeRepository challenges;
    @Autowired
    private PlatformTransactionManager manager;
    private SecretKey key;
    private LocalOtpDelivery inbox;

    @BeforeEach
    void setUp() throws Exception {
        key = KeyGenerator.getInstance("HmacSHA256").generateKey();
        inbox = new LocalOtpDelivery(Clock.fixed(START, ZoneOffset.UTC));
    }

    private OtpService at(long seconds) {
        return new OtpService(challenges, inbox, key, Clock.fixed(START.plusSeconds(seconds), ZoneOffset.UTC), manager);
    }

    @Test
    void deliversSixDigitsStoresOnlyHashAndVerifiesBoundMobileOnce() {
        String phone = "+919100000001";
        var receipt = at(0).request(phone, DEALER, SIGNUP);
        String code = inbox.latestCodeFor(phone).orElseThrow();
        assertThat(code).matches("[0-9]{6}");
        assertThat(receipt.expiresAt()).isEqualTo(START.plusSeconds(300));
        assertThat(receipt.resendAt()).isEqualTo(START.plusSeconds(30));
        UUID id = receipt.challengeId();
        assertThat(challenges.findById(id).orElseThrow().codeHash()).matches("[0-9a-f]{64}");

        expectError("INVALID_OTP", () -> at(0).verify(id, CUSTOMER, SIGNUP, code));
        expectError("INVALID_OTP", () -> at(0).verify(id, DEALER, SIGNIN, code));
        expectError("INVALID_OTP", () -> at(0).verify(id, DEALER, SIGNUP, "123"));
        assertThat(at(299).verify(id, DEALER, SIGNUP, code))
                .isEqualTo(new OtpService.VerifiedMobile(phone, DEALER, SIGNUP));
        assertThat(challenges.findById(id).orElseThrow().consumedAt()).isEqualTo(START.plusSeconds(299));
        expectError("INVALID_OTP", () -> at(299).verify(id, DEALER, SIGNUP, code));
    }

    @Test
    void expiresAtExactlyFiveMinutes() {
        String phone = "+919100000002";
        UUID id = at(0).request(phone, CUSTOMER, SIGNIN).challengeId();
        String code = inbox.latestCodeFor(phone).orElseThrow();
        expectError("INVALID_OTP", () -> at(300).verify(id, CUSTOMER, SIGNIN, code));
        assertThat(challenges.findById(id).orElseThrow().consumedAt()).isNull();
    }

    @Test
    void cooldownCoversAllFlowsAndSuccessfulResendSupersedesPreviousChallenge() {
        String phone = "+919100000003";
        UUID first = at(0).request(phone, CUSTOMER, SIGNUP).challengeId();
        String oldCode = inbox.latestCodeFor(phone).orElseThrow();
        expectError("OTP_COOLDOWN", () -> at(29).request(phone, DEALER, SIGNIN));
        UUID second = at(30).request(phone, CUSTOMER, SIGNUP).challengeId();
        expectError("INVALID_OTP", () -> at(31).verify(first, CUSTOMER, SIGNUP, oldCode));
        at(31).verify(second, CUSTOMER, SIGNUP, inbox.latestCodeFor(phone).orElseThrow());
    }

    @Test
    void limitsRequestsPerPhoneInARollingWindow() {
        String phone = "+919100000004";
        for (int i = 0; i < 5; i++) {
            at(30L * i).request(phone, DEALER, SIGNIN);
        }
        expectError("OTP_RATE_LIMIT", () -> at(899).request(phone, CUSTOMER, SIGNUP));
        at(899).request("+919100000005", CUSTOMER, SIGNUP);
        at(900).request(phone, CUSTOMER, SIGNUP);
        expectError("OTP_RATE_LIMIT", () -> at(929).request(phone, DEALER, SIGNIN));
    }

    @Test
    void persistsFailuresAcrossResendsAndUnlocksAfterFifteenMinutes() {
        String phone = "+919100000006";
        UUID first = at(0).request(phone, CUSTOMER, SIGNIN).challengeId();
        String wrong = wrongCode(phone);
        for (int i = 0; i < 4; i++) {
            expectError("INVALID_OTP", () -> at(1).verify(first, CUSTOMER, SIGNIN, wrong));
        }
        assertThat(challenges.findById(first).orElseThrow().failedAttempts()).isEqualTo(4);
        UUID second = at(30).request(phone, CUSTOMER, SIGNIN).challengeId();
        expectError("INVALID_OTP", () -> at(31).verify(second, CUSTOMER, SIGNIN, wrongCode(phone)));
        String correct = inbox.latestCodeFor(phone).orElseThrow();
        expectError("OTP_LOCKED", () -> at(32).verify(second, CUSTOMER, SIGNIN, correct));
        expectError("OTP_LOCKED", () -> at(930).request(phone, DEALER, SIGNUP));
        UUID next = at(931).request(phone, CUSTOMER, SIGNIN).challengeId();
        at(932).verify(next, CUSTOMER, SIGNIN, inbox.latestCodeFor(phone).orElseThrow());
    }

    @Test
    void rejectsInvalidInputBeforeDelivery() {
        expectError("INVALID_OTP_REQUEST", () -> at(0).request("123", DEALER, SIGNIN));
        expectError("INVALID_OTP_REQUEST", () -> at(0).request("+919100000007", ADMIN, SIGNUP));
        expectError("INVALID_OTP", () -> at(0).verify(UUID.randomUUID(), CUSTOMER, SIGNIN, "000000"));
        assertThat(inbox.latestCodeFor("+919100000007")).isEmpty();
    }

    @Test
    void providerFailureIsSanitizedAndDoesNotReplaceDeliveredChallenge() {
        String phone = "+919100000008";
        UUID id = at(0).request(phone, CUSTOMER, SIGNUP).challengeId();
        var failing = new OtpService(challenges, (to, code, expiry) -> {
            throw new IllegalStateException("provider error " + code);
        }, key, Clock.fixed(START.plusSeconds(30), ZoneOffset.UTC), manager);
        assertThatThrownBy(() -> failing.request(phone, CUSTOMER, SIGNUP))
                .isInstanceOf(ApiException.class).hasMessage("Unable to send the code.").hasNoCause();
        expectError("OTP_COOLDOWN", () -> at(31).request(phone, CUSTOMER, SIGNUP));
        at(31).verify(id, CUSTOMER, SIGNUP, inbox.latestCodeFor(phone).orElseThrow());
    }

    @Test
    void delayedDeliveryCannotReactivateAnOlderChallenge() {
        String phone = "+919100000009";
        var delayed = new OtpService(challenges, (to, code, expiry) -> {
            var newer = at(30).request(phone, DEALER, SIGNIN);
            at(31).verify(newer.challengeId(), DEALER, SIGNIN, inbox.latestCodeFor(phone).orElseThrow());
        }, key, Clock.fixed(START, ZoneOffset.UTC), manager);
        expectError("INVALID_OTP", () -> delayed.request(phone, DEALER, SIGNIN));
    }

    @Test
    void serializesConcurrentFirstRequestsAndConsumption() throws Exception {
        String phone = "+919100000010";
        var ids = new ConcurrentLinkedQueue<UUID>();
        assertThat(race(4, () -> ids.add(at(0).request(phone, DEALER, SIGNUP).challengeId())))
                .containsExactlyInAnyOrder("OK", "OTP_COOLDOWN", "OTP_COOLDOWN", "OTP_COOLDOWN");
        String code = inbox.latestCodeFor(phone).orElseThrow();
        UUID id = ids.remove();
        assertThat(race(4, () -> at(1).verify(id, DEALER, SIGNUP, code)))
                .containsExactlyInAnyOrder("OK", "INVALID_OTP", "INVALID_OTP", "INVALID_OTP");
    }

    @Test
    void concurrentFailuresCannotExceedAttemptLimit() throws Exception {
        String phone = "+919100000011";
        UUID id = at(0).request(phone, CUSTOMER, SIGNIN).challengeId();
        String wrong = wrongCode(phone);
        assertThat(race(7, () -> at(1).verify(id, CUSTOMER, SIGNIN, wrong)))
                .containsExactlyInAnyOrder("INVALID_OTP", "INVALID_OTP", "INVALID_OTP", "INVALID_OTP",
                        "INVALID_OTP", "OTP_LOCKED", "OTP_LOCKED");
        assertThat(challenges.findById(id).orElseThrow().failedAttempts()).isEqualTo(5);
    }

    private String wrongCode(String phone) {
        return inbox.latestCodeFor(phone).orElseThrow().equals("000000") ? "000001" : "000000";
    }

    private static void expectError(String error, Runnable action) {
        assertThatThrownBy(action::run).isInstanceOfSatisfying(ApiException.class,
                exception -> assertThat(exception.code()).isEqualTo(error));
    }

    private static List<String> race(int count, Runnable action) throws Exception {
        var barrier = new CyclicBarrier(count);
        try (var pool = Executors.newFixedThreadPool(count)) {
            List<Future<String>> tasks = new ArrayList<>();
            for (int i = 0; i < count; i++) {
                tasks.add(pool.submit(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    try {
                        action.run();
                        return "OK";
                    } catch (ApiException failure) {
                        return failure.code();
                    }
                }));
            }
            List<String> results = new ArrayList<>();
            for (Future<String> task : tasks) {
                results.add(task.get(15, TimeUnit.SECONDS));
            }
            return results;
        }
    }
}

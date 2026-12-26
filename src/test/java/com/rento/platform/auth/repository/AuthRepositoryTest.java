package com.rento.platform.auth.repository;

import com.rento.platform.auth.AuthTestDatabase;
import com.rento.platform.auth.domain.Identity;
import com.rento.platform.auth.domain.OtpChallenge;
import com.rento.platform.auth.domain.RefreshSession;
import com.rento.platform.auth.domain.Role;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringJUnitConfig(AuthTestDatabase.class)
class AuthRepositoryTest {
    private static final Instant CREATED = Instant.parse("2026-01-01T12:30:00.123456Z");

    @Autowired
    private IdentityRepository identities;
    @Autowired
    private OtpChallengeRepository challenges;
    @Autowired
    private RefreshSessionRepository sessions;

    @Test
    void sharesOneMobileIdentityAcrossRolesAndRejectsDuplicates() {
        var user = new Identity(UUID.randomUUID(), "+919000000001", null, null, CREATED);
        identities.insert(user, Role.DEALER);
        identities.addRole(user.userId(), Role.CUSTOMER);

        assertThat(identities.findByPhone(user.phoneE164())).contains(user);
        assertThat(identities.findByUserId(user.userId())).contains(user);
        assertThat(identities.findRoles(user.userId())).containsExactlyInAnyOrder(Role.CUSTOMER, Role.DEALER);
        assertThatThrownBy(() -> identities.addRole(user.userId(), Role.DEALER))
                .isInstanceOf(DuplicateKeyException.class);
        var duplicate = new Identity(UUID.randomUUID(), user.phoneE164(), null, null, CREATED);
        assertThatThrownBy(() -> identities.insert(duplicate, Role.CUSTOMER))
                .isInstanceOf(DuplicateKeyException.class);
        assertThat(identities.findByUserId(duplicate.userId())).isEmpty();
    }

    @Test
    void normalizesEmailForLookupAndUniqueness() {
        var admin = new Identity(UUID.randomUUID(), null, " Admin@example.test ", "password-hash", CREATED);
        identities.insert(admin, Role.ADMIN);
        var found = identities.findByEmail("ADMIN@EXAMPLE.TEST").orElseThrow();
        assertThat(found.userId()).isEqualTo(admin.userId());
        assertThat(found.email()).isEqualTo("admin@example.test");
        assertThat(found.passwordHash()).isEqualTo(admin.passwordHash());
        var duplicate = new Identity(UUID.randomUUID(), null, found.email(), "other-hash", CREATED);
        assertThatThrownBy(() -> identities.insert(duplicate, Role.ADMIN)).isInstanceOf(DuplicateKeyException.class);
    }

    @Test
    void requiresAnIdentifierAndRejectsMalformedMobileNumbers() {
        var missing = new Identity(UUID.randomUUID(), null, null, null, CREATED);
        var invalid = new Identity(UUID.randomUUID(), "9000000002", null, null, CREATED);
        assertThatThrownBy(() -> identities.insert(missing, Role.CUSTOMER))
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> identities.insert(invalid, Role.DEALER))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void failedInitialRoleAssignmentRollsBackIdentity() {
        var user = new Identity(UUID.randomUUID(), "+919000000003", null, null, CREATED);
        assertThatThrownBy(() -> identities.insert(user, null)).isInstanceOf(NullPointerException.class);
        assertThat(identities.findByUserId(user.userId())).isEmpty();
    }

    @Test
    void storesSignupChallengeBeforeIdentityExistsAndRestrictsMobileRoles() {
        var challenge = new OtpChallenge(UUID.randomUUID(), "+919000000004", Role.DEALER,
                OtpChallenge.Purpose.SIGNUP, "code-hash", 0, CREATED, CREATED.plusSeconds(300), null);
        challenges.insert(challenge);
        assertThat(challenges.findById(challenge.id())).contains(challenge);

        var admin = new OtpChallenge(UUID.randomUUID(), challenge.phoneE164(), Role.ADMIN,
                challenge.purpose(), challenge.codeHash(), 0, CREATED, challenge.expiresAt(), null);
        assertThatThrownBy(() -> challenges.insert(admin)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void rejectsInvalidChallengeState() {
        var negativeAttempts = new OtpChallenge(UUID.randomUUID(), "+919000000005", Role.CUSTOMER,
                OtpChallenge.Purpose.SIGNIN, "code-hash", -1, CREATED, CREATED.plusSeconds(300), null);
        var lateConsumption = new OtpChallenge(UUID.randomUUID(), "+919000000005", Role.CUSTOMER,
                OtpChallenge.Purpose.SIGNIN, "code-hash", 1, CREATED, CREATED.plusSeconds(300), CREATED.plusSeconds(300));
        assertThatThrownBy(() -> challenges.insert(negativeAttempts)).isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> challenges.insert(lateConsumption)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void requiresSessionOwnerAndUniqueTokenHash() {
        var user = new Identity(UUID.randomUUID(), "+919000000006", null, null, CREATED);
        var session = new RefreshSession(UUID.randomUUID(), user.userId(), Role.CUSTOMER, UUID.randomUUID(),
                "token-hash", CREATED, CREATED.plusSeconds(3600), null);
        assertThatThrownBy(() -> sessions.insert(session)).isInstanceOf(DataIntegrityViolationException.class);
        identities.insert(user, Role.CUSTOMER);
        sessions.insert(session);
        assertThat(sessions.findByTokenHash(session.tokenHash())).contains(session);
        var duplicate = new RefreshSession(UUID.randomUUID(), user.userId(), Role.CUSTOMER, UUID.randomUUID(),
                session.tokenHash(), CREATED, session.expiresAt(), null);
        assertThatThrownBy(() -> sessions.insert(duplicate)).isInstanceOf(DuplicateKeyException.class);
    }
}

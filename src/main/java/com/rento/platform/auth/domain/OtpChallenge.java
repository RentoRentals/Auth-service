package com.rento.platform.auth.domain;

import java.time.Instant;
import java.util.UUID;

public record OtpChallenge(
        UUID id,
        String phoneE164,
        Role role,
        Purpose purpose,
        String codeHash,
        int failedAttempts,
        Instant createdAt,
        Instant expiresAt,
        Instant consumedAt) {

    public enum Purpose {
        SIGNUP,
        SIGNIN
    }

    @Override
    public String toString() {
        return "OtpChallenge[id=" + id + "]";
    }
}

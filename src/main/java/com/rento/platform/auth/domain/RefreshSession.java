package com.rento.platform.auth.domain;

import java.time.Instant;
import java.util.UUID;

public record RefreshSession(
        UUID id,
        UUID userId,
        Role role,
        UUID familyId,
        String tokenHash,
        Instant createdAt,
        Instant expiresAt,
        Instant revokedAt) {

    @Override
    public String toString() {
        return "RefreshSession[id=" + id + ", userId=" + userId + "]";
    }
}

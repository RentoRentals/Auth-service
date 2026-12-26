package com.rento.platform.auth.domain;

import java.time.Instant;
import java.util.UUID;

public record Identity(
        UUID userId,
        String phoneE164,
        String email,
        String passwordHash,
        Instant createdAt) {

    @Override
    public String toString() {
        return "Identity[userId=" + userId + "]";
    }
}

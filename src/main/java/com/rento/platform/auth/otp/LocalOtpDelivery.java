package com.rento.platform.auth.otp;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;

public final class LocalOtpDelivery implements OtpDelivery {
    private final Clock clock;
    private String recipient;
    private String code;
    private Instant expiresAt;

    LocalOtpDelivery(Clock clock) {
        this.clock = clock;
    }

    @Override
    public synchronized void send(String phoneE164, String code, Instant expiresAt) {
        this.recipient = phoneE164;
        this.code = code;
        this.expiresAt = expiresAt;
    }

    public synchronized Optional<String> latestCodeFor(String phoneE164) {
        if (phoneE164.equals(recipient) && clock.instant().isBefore(expiresAt)) {
            return Optional.of(code);
        }
        return Optional.empty();
    }
}

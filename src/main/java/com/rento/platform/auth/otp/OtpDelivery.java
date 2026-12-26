package com.rento.platform.auth.otp;

import java.time.Instant;

@FunctionalInterface
public interface OtpDelivery {
    /** Return only after the provider accepts the message. Throw on failure. */
    void send(String phoneE164, String code, Instant expiresAt);
}

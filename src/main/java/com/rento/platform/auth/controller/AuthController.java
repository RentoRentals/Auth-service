package com.rento.platform.auth.controller;

import com.rento.platform.auth.domain.OtpChallenge.Purpose;
import com.rento.platform.auth.otp.LocalOtpDelivery;
import com.rento.platform.auth.service.AuthService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final AuthService auth;
    private final Optional<LocalOtpDelivery> local;

    public AuthController(AuthService auth, Optional<LocalOtpDelivery> local) {
        this.auth = auth;
        this.local = local;
    }

    public record Mobile(@NotBlank @Pattern(regexp = "[+][1-9][0-9]{7,14}") String phone) {}
    public record Challenge(UUID challengeId, Instant expiresAt, Instant resendAt, String localCode) {}
    public record Verification(@NotNull UUID challengeId, @NotBlank @Pattern(regexp = "[0-9]{6}") String code) {}
    public record Credentials(@NotBlank @Email @Size(max = 320) String email,
                              @NotBlank @Size(max = 72) String password) {}
    public record Refresh(@NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{43}") String refreshToken) {}

    @PostMapping("/{flow:signup|signin}/otp")
    Challenge request(@PathVariable String flow, @Valid @RequestBody Mobile input) {
        var receipt = auth.request(input.phone(), purpose(flow));
        String code = local.flatMap(inbox -> inbox.latestCodeFor(input.phone())).orElse(null);
        return new Challenge(receipt.challengeId(), receipt.expiresAt(), receipt.resendAt(), code);
    }

    @PostMapping("/{flow:signup|signin}/verify")
    AuthService.Login verify(@PathVariable String flow, @Valid @RequestBody Verification input) {
        return auth.verify(input.challengeId(), input.code(), purpose(flow));
    }

    private Purpose purpose(String flow) {
        return flow.equals("signup") ? Purpose.SIGNUP : Purpose.SIGNIN;
    }

    @PostMapping("/admin/login")
    AuthService.Login admin(@Valid @RequestBody Credentials input) {
        return auth.adminLogin(input.email(), input.password());
    }

    @PostMapping("/refresh")
    AuthService.Login refresh(@Valid @RequestBody Refresh input) {
        return auth.refresh(input.refreshToken());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(@Valid @RequestBody Refresh input) {
        auth.logout(input.refreshToken());
    }

    @GetMapping("/me")
    AuthService.User me(@AuthenticationPrincipal Jwt jwt) {
        return auth.current(jwt);
    }
}

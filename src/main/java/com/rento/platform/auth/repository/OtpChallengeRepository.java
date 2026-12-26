package com.rento.platform.auth.repository;

import com.rento.platform.auth.domain.OtpChallenge;
import org.springframework.jdbc.core.DataClassRowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

@Repository
public class OtpChallengeRepository {
    private static final DataClassRowMapper<OtpChallenge> ROW_MAPPER = new DataClassRowMapper<>(OtpChallenge.class);
    private static final DataClassRowMapper<PhoneState> PHONE_MAPPER = new DataClassRowMapper<>(PhoneState.class);
    private final NamedParameterJdbcTemplate jdbc;

    public record PhoneState(String phoneE164, int failedAttempts, Instant lastFailedAt) {}

    public OtpChallengeRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void insert(OtpChallenge challenge) {
        jdbc.update("""
                INSERT INTO otp_challenge (
                    id, phone_e164, role_name, purpose, code_hash, failed_attempts, created_at, expires_at, consumed_at
                ) VALUES (
                    :id, :phone, :role, :purpose, :codeHash, :failedAttempts, :createdAt, :expiresAt, :consumedAt
                )
                """, new MapSqlParameterSource()
                .addValue("id", challenge.id())
                .addValue("phone", challenge.phoneE164())
                .addValue("role", challenge.role().name())
                .addValue("purpose", challenge.purpose().name())
                .addValue("codeHash", challenge.codeHash())
                .addValue("failedAttempts", challenge.failedAttempts())
                .addValue("createdAt", Timestamp.from(challenge.createdAt()))
                .addValue("expiresAt", Timestamp.from(challenge.expiresAt()))
                .addValue("consumedAt", challenge.consumedAt() == null ? null : Timestamp.from(challenge.consumedAt())));
    }

    public Optional<OtpChallenge> findById(UUID id) {
        return jdbc.query("""
                SELECT id, phone_e164, role_name AS "role", purpose, code_hash, failed_attempts,
                       created_at, expires_at, consumed_at
                FROM otp_challenge WHERE id = :id
                """, Map.of("id", id), ROW_MAPPER).stream().findFirst();
    }

    public PhoneState lockPhone(String phone) {
        var params = Map.of("phone", phone);
        jdbc.update("""
                INSERT INTO otp_phone_state (phone_e164) VALUES (:phone) ON CONFLICT DO NOTHING
                """, params);
        return jdbc.queryForObject("""
                SELECT phone_e164, failed_attempts, last_failed_at
                FROM otp_phone_state WHERE phone_e164 = :phone FOR UPDATE
                """, params, PHONE_MAPPER);
    }

    public Optional<PhoneState> lockCurrentChallenge(UUID id) {
        return jdbc.query("""
                SELECT phone_e164, failed_attempts, last_failed_at
                FROM otp_phone_state WHERE current_challenge_id = :id FOR UPDATE
                """, Map.of("id", id), PHONE_MAPPER).stream().findFirst();
    }

    public List<Instant> recentRequests(String phone, Instant since, int limit) {
        return jdbc.query("""
                SELECT created_at FROM otp_challenge
                WHERE phone_e164 = :phone AND created_at > :since
                ORDER BY created_at DESC LIMIT :limit
                """, Map.of("phone", phone, "since", Timestamp.from(since), "limit", limit),
                (rs, row) -> rs.getTimestamp("created_at").toInstant());
    }

    public boolean activateLatest(OtpChallenge challenge) {
        return jdbc.update("""
                UPDATE otp_phone_state SET current_challenge_id = :id
                WHERE phone_e164 = :phone AND :id = (
                    SELECT id FROM otp_challenge WHERE phone_e164 = :phone ORDER BY created_at DESC LIMIT 1
                )
                """, Map.of("id", challenge.id(), "phone", challenge.phoneE164())) == 1;
    }

    public void recordFailure(OtpChallenge challenge, int failures, Instant now) {
        jdbc.update("UPDATE otp_challenge SET failed_attempts = failed_attempts + 1 WHERE id = :id",
                Map.of("id", challenge.id()));
        jdbc.update("""
                UPDATE otp_phone_state SET failed_attempts = :failures, last_failed_at = :now
                WHERE current_challenge_id = :id
                """, Map.of("id", challenge.id(), "failures", failures, "now", Timestamp.from(now)));
    }

    public void consume(UUID id, Instant now) {
        jdbc.update("UPDATE otp_challenge SET consumed_at = :now WHERE id = :id",
                Map.of("id", id, "now", Timestamp.from(now)));
        jdbc.update("""
                UPDATE otp_phone_state SET current_challenge_id = NULL, failed_attempts = 0, last_failed_at = NULL
                WHERE current_challenge_id = :id
                """, Map.of("id", id));
    }
}

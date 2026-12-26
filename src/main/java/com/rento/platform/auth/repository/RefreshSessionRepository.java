package com.rento.platform.auth.repository;

import com.rento.platform.auth.domain.RefreshSession;
import org.springframework.jdbc.core.DataClassRowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

@Repository
public class RefreshSessionRepository {
    private static final DataClassRowMapper<RefreshSession> ROW_MAPPER = new DataClassRowMapper<>(RefreshSession.class);
    private final NamedParameterJdbcTemplate jdbc;

    public RefreshSessionRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void insert(RefreshSession session) {
        jdbc.update("""
                INSERT INTO refresh_session (
                    id, user_id, session_role, family_id, token_hash, created_at, expires_at, revoked_at
                ) VALUES (
                    :id, :userId, :role, :familyId, :tokenHash, :createdAt, :expiresAt, :revokedAt
                )
                """, new MapSqlParameterSource()
                .addValue("id", session.id())
                .addValue("userId", session.userId())
                .addValue("role", session.role().name())
                .addValue("familyId", session.familyId())
                .addValue("tokenHash", session.tokenHash())
                .addValue("createdAt", Timestamp.from(session.createdAt()))
                .addValue("expiresAt", Timestamp.from(session.expiresAt()))
                .addValue("revokedAt", session.revokedAt() == null ? null : Timestamp.from(session.revokedAt())));
    }

    public Optional<RefreshSession> findByTokenHash(String tokenHash) {
        return jdbc.query("SELECT *, session_role AS \"role\" FROM refresh_session WHERE token_hash = :tokenHash",
                Map.of("tokenHash", tokenHash), ROW_MAPPER).stream().findFirst();
    }

    public void revoke(String tokenHash, Instant now) {
        jdbc.update("""
                UPDATE refresh_session SET revoked_at = :now WHERE token_hash = :hash AND revoked_at IS NULL
                """, Map.of("hash", tokenHash, "now", Timestamp.from(now)));
    }
}

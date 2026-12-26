package com.rento.platform.auth.repository;

import com.rento.platform.auth.domain.Identity;
import com.rento.platform.auth.domain.Role;
import org.springframework.jdbc.core.DataClassRowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Repository
public class IdentityRepository {
    private static final DataClassRowMapper<Identity> ROW_MAPPER = new DataClassRowMapper<>(Identity.class);
    private final NamedParameterJdbcTemplate jdbc;

    public IdentityRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional
    public void insert(Identity identity, Role initialRole) {
        jdbc.update("""
                INSERT INTO auth_identity (user_id, phone_e164, email, password_hash, created_at)
                VALUES (:userId, :phone, LOWER(TRIM(:email)), :passwordHash, :createdAt)
                """, new MapSqlParameterSource()
                .addValue("userId", identity.userId())
                .addValue("phone", identity.phoneE164())
                .addValue("email", identity.email())
                .addValue("passwordHash", identity.passwordHash())
                .addValue("createdAt", Timestamp.from(identity.createdAt())));
        addRole(identity.userId(), initialRole);
    }

    public void addRole(UUID userId, Role role) {
        jdbc.update("""
                INSERT INTO identity_role (user_id, role_name) VALUES (:userId, :role)
                """, Map.of("userId", userId, "role", role.name()));
    }

    public Set<Role> findRoles(UUID userId) {
        return Set.copyOf(jdbc.query("""
                SELECT role_name FROM identity_role WHERE user_id = :userId
                """, Map.of("userId", userId), (rs, row) -> Role.valueOf(rs.getString("role_name"))));
    }

    public Optional<Identity> findByUserId(UUID userId) {
        return jdbc.query("SELECT * FROM auth_identity WHERE user_id = :userId",
                Map.of("userId", userId), ROW_MAPPER).stream().findFirst();
    }

    public Optional<Identity> findByPhone(String phone) {
        return jdbc.query("SELECT * FROM auth_identity WHERE phone_e164 = :phone",
                Map.of("phone", phone), ROW_MAPPER).stream().findFirst();
    }

    public Optional<Identity> findByEmail(String email) {
        return jdbc.query("SELECT * FROM auth_identity WHERE email = LOWER(TRIM(:email))",
                Map.of("email", email), ROW_MAPPER).stream().findFirst();
    }
}

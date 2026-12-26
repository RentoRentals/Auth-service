package com.rento.platform.auth;

import com.jayway.jsonpath.JsonPath;
import com.rento.platform.auth.domain.Identity;
import com.rento.platform.auth.domain.Role;
import com.rento.platform.auth.repository.IdentityRepository;
import com.rento.platform.auth.service.DealerClient;
import com.rento.platform.foundation.api.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:authFlows;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.datasource.hikari.schema=public",
        "spring.sql.init.schema-locations=classpath:db/migration/V1__auth_schema.sql,"
                + "classpath:db/migration/V2__otp_phone_state.sql,classpath:db/migration/V3__session_role.sql",
        "RENTO_LOCAL_ADMIN_EMAIL=", "RENTO_LOCAL_ADMIN_PASSWORD="
})
@ActiveProfiles("local")
@AutoConfigureMockMvc
class AuthFlowTest {
    private static final String BASE = "/api/v1/auth/";
    @Autowired private MockMvc mvc;
    @Autowired private IdentityRepository identities;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private JwtDecoder decoder;
    @Autowired private PasswordEncoder passwords;
    @MockitoBean private DealerClient dealer;

    @Test
    void signupRecoversAfterDealerOutageBySigningInWithSameIdentity() throws Exception {
        String phone = "+919000009001";
        var profile = new DealerClient.Onboarding(UUID.randomUUID(), null, "DRAFT", false, false, false);
        when(dealer.ensureProfile(anyString()))
                .thenThrow(new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "DEALER_UNAVAILABLE", "Retry sign-in."))
                .thenReturn(profile);
        String verification = challenge("signup", phone);
        mvc.perform(post(BASE + "signup/verify").contentType("application/json").content(verification))
                .andExpect(status().isServiceUnavailable());
        UUID id = identities.findByPhone(phone).orElseThrow().userId();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM refresh_session WHERE user_id = ?", Integer.class, id))
                .isZero();
        mvc.perform(post(BASE + "signup/otp").contentType("application/json").content(mobile(phone)))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("ACCOUNT_EXISTS"));
        jdbc.update("UPDATE otp_challenge SET created_at = ? WHERE phone_e164 = ?",
                java.sql.Timestamp.from(Instant.now().minusSeconds(31)), phone);
        mvc.perform(post(BASE + "signin/verify").contentType("application/json").content(challenge("signin", phone)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.user.userId").value(id.toString()))
                .andExpect(jsonPath("$.user.onboarding.dealerId").value(profile.dealerId().toString()));
    }

    @Test
    void mobileSessionCannotInheritAdminRoleAndLogoutRevokesRefresh() throws Exception {
        String phone = "+919000009002";
        String secret = UUID.randomUUID().toString();
        var admin = new Identity(UUID.randomUUID(), phone, "owner@example.test", passwords.encode(secret), Instant.now());
        identities.insert(admin, Role.ADMIN);
        when(dealer.ensureProfile(anyString())).thenReturn(
                new DealerClient.Onboarding(UUID.randomUUID(), null, "DRAFT", false, false, false));
        String login = mvc.perform(post(BASE + "signup/verify").contentType("application/json")
                        .content(challenge("signup", phone)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.user.role").value("DEALER"))
                .andReturn().getResponse().getContentAsString();
        String refresh = "{\"refreshToken\":\"" + JsonPath.read(login, "$.refreshToken") + "\"}";
        String renewed = mvc.perform(post(BASE + "refresh").contentType("application/json").content(refresh))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String access = JsonPath.read(renewed, "$.accessToken");
        var jwt = decoder.decode(access);
        assertThat(jwt.getClaimAsMap("realm_access").get("roles")).isEqualTo(java.util.List.of("DEALER"));
        assertThat(jwt.getExpiresAt()).isEqualTo(jwt.getIssuedAt().plusSeconds(900));
        mvc.perform(get(BASE + "me").header("Authorization", "Bearer " + access))
                .andExpect(status().isOk()).andExpect(jsonPath("$.role").value("DEALER"));
        mvc.perform(post(BASE + "logout").contentType("application/json").content(refresh))
                .andExpect(status().isNoContent());
        mvc.perform(post(BASE + "refresh").contentType("application/json").content(refresh))
                .andExpect(status().isUnauthorized());
        mvc.perform(post(BASE + "admin/login").contentType("application/json")
                        .content("{\"email\":\"owner@example.test\",\"password\":\"" + secret + "\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.user.role").value("ADMIN"));
    }

    private String challenge(String flow, String phone) throws Exception {
        String body = mvc.perform(post(BASE + flow + "/otp").contentType("application/json").content(mobile(phone)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return "{\"challengeId\":\"" + JsonPath.read(body, "$.challengeId")
                + "\",\"code\":\"" + JsonPath.read(body, "$.localCode") + "\"}";
    }

    private String mobile(String phone) {
        return "{\"phone\":\"" + phone + "\"}";
    }
}

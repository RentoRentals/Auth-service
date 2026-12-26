package com.rento.platform.auth;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "RENTO_LOCAL_ADMIN_EMAIL=", "RENTO_LOCAL_ADMIN_PASSWORD=",
        "spring.datasource.url=jdbc:h2:mem:rentoAuth;MODE=PostgreSQL",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.datasource.hikari.schema=PUBLIC"
})
@ActiveProfiles("local")
@AutoConfigureMockMvc
class AuthServiceApplicationTest {
    @Autowired
    private MockMvc mvc;

    @Test
    void exposesHealthAndPreservesCorrelationId() throws Exception {
        mvc.perform(get("/health").header("X-Correlation-ID", "health-check"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Correlation-ID", "health-check"))
                .andExpect(jsonPath("$.status").value("UP"));
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void localDevelopmentHeadersCannotGrantAccess() throws Exception {
        mvc.perform(get("/actuator/info")
                        .header("X-Dev-Role", "PLATFORM_ADMIN")
                        .header("X-Dev-Subject", "local-admin"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().exists("X-Correlation-ID"));
    }
}

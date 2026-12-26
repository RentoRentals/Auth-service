package com.rento.platform.auth;

import com.rento.platform.auth.repository.IdentityRepository;
import com.rento.platform.auth.repository.OtpChallengeRepository;
import com.rento.platform.auth.repository.RefreshSessionRepository;
import org.flywaydb.core.Flyway;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.transaction.annotation.EnableTransactionManagement;

import javax.sql.DataSource;

@TestConfiguration
@EnableTransactionManagement
@Import({IdentityRepository.class, OtpChallengeRepository.class, RefreshSessionRepository.class})
public class AuthTestDatabase {
    @Bean
    DataSource dataSource() {
        var source = new DriverManagerDataSource();
        source.setUrl(System.getProperty("rento.test.jdbcUrl",
                "jdbc:h2:mem:authTest;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1"));
        source.setUsername(System.getProperty("rento.test.username", "sa"));
        source.setPassword(System.getenv("RENTO_TEST_DB_PASSWORD"));
        var flyway = Flyway.configure().dataSource(source).schemas("auth").load();
        flyway.migrate();
        flyway.validate();
        source.setSchema("auth");
        return source;
    }

    @Bean
    NamedParameterJdbcTemplate jdbc(DataSource source) {
        return new NamedParameterJdbcTemplate(source);
    }

    @Bean
    JdbcTransactionManager transactionManager(DataSource source) {
        return new JdbcTransactionManager(source);
    }
}

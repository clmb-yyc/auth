package com.clmb.auth;

import com.clmb.auth.account.User;
import com.clmb.auth.account.UserRepo;
import com.clmb.auth.refresh.RefreshRequest;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import javax.crypto.spec.SecretKeySpec;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthApplicationTests {
    private static final String CREDENTIALS = """
            {"username":"climber","password":"password123"}
            """;

    @Autowired MockMvc mvc;
    @Autowired JsonMapper json;
    @Autowired JdbcTemplate database;
    @Autowired UserRepo users;
    @Autowired HikariDataSource pool;
    @MockitoSpyBean PasswordEncoder passwords;
    @Value("${auth.jwt.secret}") String signingSecret;

    @BeforeEach
    void clearUsers() {
        database.update("DELETE FROM users");
    }

    @Test
    void healthCheckDoesNotRequireAuthentication() throws Exception {
        mvc.perform(get("/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void signupAndLoginIssueSignedTokensWithoutExposingCredentials() throws Exception {
        send("/signup", CREDENTIALS)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.role").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
        send("/signup", CREDENTIALS).andExpect(status().isConflict());
        send("/login", CREDENTIALS.replace("password123", "wrong")).andExpect(status().isUnauthorized());

        User user = users.findByUsername("climber");
        assertThat(user.getPasswordHash()).startsWith("{bcrypt}");
        assertThat(passwords.matches("password123", user.getPasswordHash())).isTrue();
        assertThat(database.queryForObject("SELECT last_login_at FROM users WHERE id = ?", Timestamp.class, user.getId()))
                .isNull();

        JsonNode tokens = login();
        Jwt jwt = decode(tokens);
        assertThat(jwt.getSubject()).isEqualTo(user.getId().toString());
        assertThat(jwt.getClaimAsString("preferred_username")).isEqualTo(user.getUsername());
        assertThat(jwt.getClaims()).doesNotContainKey("authorities");
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(15));

        String storedHash = database.queryForObject("SELECT token_hash FROM refresh_tokens", String.class);
        assertThat(storedHash).matches("[0-9a-f]{64}").isNotEqualTo(tokens.get("refreshToken").asString());
        assertThat(database.queryForObject("SELECT last_login_at FROM users WHERE id = ?", Timestamp.class, user.getId()))
                .isNotNull();
    }

    @Test
    void passwordVerificationRunsAfterReturningTheDatabaseConnection() throws Exception {
        send("/signup", CREDENTIALS).andExpect(status().isCreated());

        doAnswer(invocation -> {
            assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isFalse();
            assertThat(pool.getHikariPoolMXBean().getActiveConnections()).isZero();
            return invocation.callRealMethod();
        }).when(passwords).matches(eq("password123"), anyString());

        login();

        verify(passwords).matches(eq("password123"), anyString());
    }

    @Test
    void loginRejectsAPasswordChangedDuringVerification() throws Exception {
        send("/signup", CREDENTIALS).andExpect(status().isCreated());
        String replacementHash = passwords.encode("new-password123");
        doAnswer(invocation -> {
            Object matches = invocation.callRealMethod();
            database.update("""
                    UPDATE users SET password_hash = ?, password_changed_at = ? WHERE username = ?
                    """, replacementHash, Timestamp.from(Instant.now().plusSeconds(1)), "climber");
            return matches;
        }).when(passwords).matches(eq("password123"), anyString());

        send("/login", CREDENTIALS).andExpect(status().isUnauthorized());

        assertThat(database.queryForObject("SELECT COUNT(*) FROM refresh_tokens", Integer.class)).isZero();
        assertThat(database.queryForObject("SELECT last_login_at FROM users", Timestamp.class)).isNull();
    }

    @Test
    void signupStoresOptionalNamesAndUniqueEmail() throws Exception {
        String profile = """
                {"username":"climber","password":"password123","firstName":" Zoë ",
                 "lastName":"Martin","email":" Climber@Example.com "}
                """;
        send("/signup", profile).andExpect(status().isCreated());
        var stored = database.queryForMap("""
                SELECT first_name, last_name, email, created_at, updated_at, password_changed_at, email_verified_at
                FROM users WHERE username = 'climber'
                """);
        assertThat(stored).containsEntry("first_name", "Zoë")
                .containsEntry("last_name", "Martin").containsEntry("email", "climber@example.com")
                .containsEntry("email_verified_at", null);
        assertThat(stored.get("created_at")).isNotNull();
        assertThat(stored.get("updated_at")).isNotNull();
        assertThat(stored.get("password_changed_at")).isNotNull();
        send("/signup", profile.replace("\"climber\"", "\"another\"").replace("Climber@Example.com", "climber@example.com"))
                .andExpect(status().isConflict());
        send("/signup", profile.replace("\"climber\"", "\"another\"").replace("Climber@Example.com", "invalid-email"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void disabledAccountsCannotLogInOrRefresh() throws Exception {
        send("/signup", CREDENTIALS).andExpect(status().isCreated());
        String refreshToken = login().get("refreshToken").asString();
        database.update("UPDATE users SET disabled_at = CURRENT_TIMESTAMP WHERE username = 'climber'");

        send("/login", CREDENTIALS).andExpect(status().isUnauthorized());
        refresh(refreshToken).andExpect(status().isUnauthorized());
    }

    @Test
    void refreshRotatesTheTokenAndPreservesUserIdentity() throws Exception {
        send("/signup", CREDENTIALS).andExpect(status().isCreated());
        JsonNode first = login();
        Timestamp lastLogin = database.queryForObject("SELECT last_login_at FROM users", Timestamp.class);
        String oldToken = first.get("refreshToken").asString();

        JsonNode rotated = read(refresh(oldToken).andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store")));
        String newToken = rotated.get("refreshToken").asString();
        assertThat(newToken).isNotEqualTo(oldToken);
        Jwt jwt = decode(rotated);
        assertThat(jwt.getSubject()).isEqualTo(decode(first).getSubject());
        assertThat(jwt.getClaims()).doesNotContainKey("authorities");
        assertThat(database.queryForObject("SELECT last_login_at FROM users", Timestamp.class)).isEqualTo(lastLogin);

        refresh(oldToken).andExpect(status().isUnauthorized());
        refresh(first.get("accessToken").asString()).andExpect(status().isUnauthorized());
        database.update("UPDATE refresh_tokens SET expires_at = ?", Timestamp.from(Instant.now().minusSeconds(60)));
        refresh(newToken).andExpect(status().isUnauthorized());
    }

    @Test
    void concurrentRequestsCanRedeemARefreshTokenOnlyOnce() throws Exception {
        send("/signup", CREDENTIALS).andExpect(status().isCreated());
        String token = login().get("refreshToken").asString();
        CyclicBarrier start = new CyclicBarrier(2);
        try (var executor = Executors.newFixedThreadPool(2)) {
            Callable<Integer> redeem = () -> {
                start.await(10, TimeUnit.SECONDS);
                return refresh(token).andReturn().getResponse().getStatus();
            };
            var first = executor.submit(redeem);
            var second = executor.submit(redeem);
            assertThat(List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 401);
        }
        assertThat(database.queryForObject("SELECT COUNT(*) FROM refresh_tokens", Integer.class)).isEqualTo(1);
    }

    private JsonNode login() throws Exception {
        return read(send("/login", CREDENTIALS)
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(jsonPath("$.refreshExpiresIn").value(604800)));
    }

    private ResultActions refresh(String token) throws Exception {
        return send("/refresh", json.writeValueAsString(new RefreshRequest(token)));
    }

    private ResultActions send(String endpoint, String body) throws Exception {
        return mvc.perform(post("/api/auth" + endpoint).contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private JsonNode read(ResultActions response) throws Exception {
        return json.readTree(response.andReturn().getResponse().getContentAsString());
    }

    private Jwt decode(JsonNode tokens) {
        byte[] key = Base64.getDecoder().decode(signingSecret);
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(new SecretKeySpec(key, "HmacSHA256"))
                .macAlgorithm(MacAlgorithm.HS256).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer("clmb-auth"));
        return decoder.decode(tokens.get("accessToken").asString());
    }
}

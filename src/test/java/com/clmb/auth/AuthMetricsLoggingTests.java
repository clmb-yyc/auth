package com.clmb.auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.test.context.ActiveProfiles;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "AUTH_METRICS_LOGGING_ENABLED=true",
        "server.address=127.0.0.1",
        "spring.datasource.url=jdbc:h2:mem:authmetrics;MODE=PostgreSQL;DB_CLOSE_DELAY=-1"
})
@ActiveProfiles("test")
@ExtendWith(OutputCaptureExtension.class)
class AuthMetricsLoggingTests {
    private static final String METRICS_PAYLOAD = "{\"event\":\"auth_metrics\"";
    private static final String CREDENTIALS = """
            {"username":"metrics-test","password":"test-password123"}
            """;

    @Autowired JsonMapper json;
    @Value("${local.server.port}") int port;

    @Test
    void logsIntervalMetricsWithoutServingActuatorOverHttp(CapturedOutput output) throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            assertThat(post(client, "/api/auth/signup")).isEqualTo(201);
            assertThat(post(client, "/api/auth/login")).isEqualTo(200);
            assertThat(client.send(request("/actuator/metrics").build(), HttpResponse.BodyHandlers.discarding())
                    .statusCode()).isEqualTo(403);
        }

        await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> {
            var snapshots = output.getOut().lines()
                    .filter(line -> line.contains(METRICS_PAYLOAD))
                    .map(line -> json.readTree(line.substring(line.indexOf(METRICS_PAYLOAD))))
                    .toList();
            assertThat(snapshots).anySatisfy(this::assertLoginSnapshot);
            assertThat(snapshots.getLast().path("bcryptVerification").path("count").asLong()).isZero();
        });
    }

    private void assertLoginSnapshot(JsonNode snapshot) {
        assertThat(snapshot.path("bcryptVerification").path("count").asLong()).isEqualTo(1);
        assertThat(snapshot.path("bcryptVerification").path("meanMs").asDouble()).isPositive();
        assertThat(snapshot.path("gcPause").path("count").isNumber()).isTrue();

        JsonNode pool = snapshot.path("hikari").path(0);
        assertThat(pool.path("max").asDouble()).isPositive();
        assertThat(pool.path("active").isNumber()).isTrue();
        assertThat(pool.path("idle").isNumber()).isTrue();
        assertThat(pool.path("pending").isNumber()).isTrue();
        assertThat(pool.path("acquire").path("count").asLong()).isPositive();
        assertThat(pool.path("usage").path("count").asLong()).isPositive();

        JsonNode connector = snapshot.path("tomcat").path(0);
        assertThat(connector.path("max").asDouble()).isPositive();
        assertThat(connector.path("current").isNumber()).isTrue();
        assertThat(connector.path("busy").isNumber()).isTrue();

        assertThat(snapshot.path("http")).anySatisfy(endpoint -> {
            assertThat(endpoint.path("method").asString()).isEqualTo("POST");
            assertThat(endpoint.path("endpoint").asString()).isEqualTo("/api/auth/login");
            assertThat(endpoint.path("latency").path("meanMs").asDouble()).isPositive();
        });
    }

    private int post(HttpClient client, String path) throws Exception {
        var request = request(path).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(CREDENTIALS)).build();
        return client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(Duration.ofSeconds(5));
    }
}

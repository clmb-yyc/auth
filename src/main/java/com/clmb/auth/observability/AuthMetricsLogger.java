package com.clmb.auth.observability;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import tools.jackson.databind.json.JsonMapper;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

@Configuration(proxyBeanMethods = false)
@EnableScheduling
@ConditionalOnProperty(name = "auth.metrics.logging.enabled", havingValue = "true")
class AuthMetricsLogger {
    private static final Logger log = LoggerFactory.getLogger(AuthMetricsLogger.class);
    private static final long INTERVAL_MS = 5_000;

    private final MeterRegistry metrics;
    private final JsonMapper json;
    private final Map<Meter.Id, TimerTotals> previousTotals = new HashMap<>();
    private long previousSampleAt = System.nanoTime();

    AuthMetricsLogger(MeterRegistry metrics, JsonMapper json) {
        this.metrics = metrics;
        this.json = json;
    }

    @Scheduled(fixedRate = INTERVAL_MS, initialDelay = INTERVAL_MS)
    void logMetrics() {
        long now = System.nanoTime();
        long windowMs = TimeUnit.NANOSECONDS.toMillis(now - previousSampleAt);
        previousSampleAt = now;

        var snapshot = new Snapshot("auth_metrics", windowMs, hikariPools(), tomcatConnectors(),
                timings(metrics.find("jvm.gc.pause").timers()), httpRequests(),
                timings(metrics.find("auth.bcrypt.verification").timers()));
        log.info("{}", json.writeValueAsString(snapshot));
    }

    private List<HikariPool> hikariPools() {
        return metrics.find("hikaricp.connections.max").gauges().stream().map(max -> {
            String pool = max.getId().getTag("pool");
            return new HikariPool(pool,
                    gauge("hikaricp.connections.active", "pool", pool),
                    gauge("hikaricp.connections.idle", "pool", pool), finiteValue(max),
                    gauge("hikaricp.connections.pending", "pool", pool),
                    timings(metrics.find("hikaricp.connections.acquire").tag("pool", pool).timers()),
                    timings(metrics.find("hikaricp.connections.usage").tag("pool", pool).timers()));
        }).toList();
    }

    private List<TomcatConnector> tomcatConnectors() {
        return metrics.find("tomcat.threads.config.max").gauges().stream().map(max -> {
            String connector = max.getId().getTag("name");
            return new TomcatConnector(connector,
                    gauge("tomcat.threads.busy", "name", connector),
                    gauge("tomcat.threads.current", "name", connector), finiteValue(max));
        }).toList();
    }

    private List<HttpEndpoint> httpRequests() {
        // Use the MVC route tag and combine status codes for each method and route.
        Map<Route, List<Timer>> byRoute = metrics.find("http.server.requests").timers().stream()
                .collect(Collectors.groupingBy(timer ->
                        new Route(timer.getId().getTag("method"), timer.getId().getTag("uri"))));
        return byRoute.entrySet().stream()
                .map(entry -> new HttpEndpoint(entry.getKey().method(), entry.getKey().endpoint(),
                        timings(entry.getValue())))
                .toList();
    }

    private Double gauge(String name, String tag, String value) {
        return finiteValue(metrics.find(name).tag(tag, value).gauge());
    }

    private Double finiteValue(Gauge gauge) {
        if (gauge == null) {
            return null;
        }
        double value = gauge.value();
        return Double.isFinite(value) ? value : null;
    }

    private Timings timings(Collection<Timer> timers) {
        long count = 0;
        double totalMs = 0;
        for (Timer timer : timers) {
            // Micrometer timers are cumulative. Subtract the last reading per meter before aggregating tags.
            var snapshot = timer.takeSnapshot();
            var current = new TimerTotals(snapshot.count(), snapshot.total(TimeUnit.MILLISECONDS));
            var previous = previousTotals.put(timer.getId(), current);
            count += previous == null ? current.count() : current.count() - previous.count();
            totalMs += previous == null ? current.totalMs() : current.totalMs() - previous.totalMs();
        }
        return new Timings(count, totalMs, count == 0 ? null : totalMs / count);
    }

    private record Snapshot(String event, long windowMs, List<HikariPool> hikari, List<TomcatConnector> tomcat,
                            Timings gcPause, List<HttpEndpoint> http, Timings bcryptVerification) {}

    private record HikariPool(String pool, Double active, Double idle, Double max, Double pending,
                              Timings acquire, Timings usage) {}

    private record TomcatConnector(String connector, Double busy, Double current, Double max) {}

    private record Route(String method, String endpoint) {}

    private record HttpEndpoint(String method, String endpoint, Timings latency) {}

    private record TimerTotals(long count, double totalMs) {}

    private record Timings(long count, double totalMs, Double meanMs) {}
}

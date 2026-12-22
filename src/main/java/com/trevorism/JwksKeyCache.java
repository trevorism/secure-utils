package com.trevorism;

import io.jsonwebtoken.security.Jwk;
import io.jsonwebtoken.security.JwkSet;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.PublicJwk;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

public class JwksKeyCache {

    public static final Duration TIME_TO_LIVE = Duration.ofMinutes(10);
    public static final Duration REFRESH_RETRY_INTERVAL = Duration.ofSeconds(60);
    public static final Duration UNUSABLE_RETRY_INTERVAL = Duration.ofSeconds(5);
    public static final Duration UNUSABLE_WAIT = Duration.ofSeconds(1);
    public static final Duration MAX_STALENESS = Duration.ofHours(1);
    public static final String RS256 = "RS256";

    private static final Logger log = LoggerFactory.getLogger(JwksKeyCache.class);

    private final JwksSource source;
    private final Clock clock;
    private final Executor loadExecutor;
    private final Duration unusableWait;
    private volatile LoadedKeys loaded = LoadedKeys.NONE;
    private volatile Instant lastAttemptAt;
    private CompletableFuture<Void> inFlight;

    public JwksKeyCache(JwksSource source, Clock clock) {
        this(source, clock, task -> Thread.ofVirtual().name("jwks-load").start(task));
    }

    public JwksKeyCache(JwksSource source, Clock clock, Executor loadExecutor) {
        this(source, clock, loadExecutor, UNUSABLE_WAIT);
    }

    JwksKeyCache(JwksSource source, Clock clock, Executor loadExecutor, Duration unusableWait) {
        this.source = source;
        this.clock = clock;
        this.loadExecutor = loadExecutor;
        this.unusableWait = unusableWait;
    }

    public void preload() {
        load();
    }

    public boolean hasUsableKeys() {
        return loaded.usableAt(clock.instant());
    }

    public PublicJwk<?> find(String kid) {
        if (kid == null) {
            return null;
        }
        Instant now = clock.instant();
        LoadedKeys keys = loaded;
        if (!keys.usableAt(now)) {
            keys = awaitLoad(now);
        } else if ((keys.olderThan(TIME_TO_LIVE, now) || !keys.contains(kid)) && attemptAllowed(now, REFRESH_RETRY_INTERVAL)) {
            load();
        }
        return keys.usableAt(now) ? keys.get(kid) : null;
    }

    private LoadedKeys awaitLoad(Instant now) {
        CompletableFuture<Void> load = loadInFlight();
        if (load == null && attemptAllowed(now, UNUSABLE_RETRY_INTERVAL)) {
            load = load();
        }
        if (load != null) {
            try {
                load.get(unusableWait.toMillis(), TimeUnit.MILLISECONDS);
            } catch (TimeoutException | ExecutionException ignored) {
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return loaded;
    }

    private synchronized CompletableFuture<Void> loadInFlight() {
        return inFlight;
    }

    private synchronized CompletableFuture<Void> load() {
        if (inFlight != null) {
            return inFlight;
        }
        CompletableFuture<Void> load = new CompletableFuture<>();
        inFlight = load;
        try {
            loadExecutor.execute(() -> runLoad(load));
        } catch (RuntimeException e) {
            inFlight = null;
            load.complete(null);
            log.warn("Unable to start loading the published key set: {}", e.toString());
        }
        return load;
    }

    private void runLoad(CompletableFuture<Void> load) {
        try {
            fetch(clock.instant());
        } finally {
            synchronized (this) {
                if (inFlight == load) {
                    inFlight = null;
                }
            }
            load.complete(null);
        }
    }

    private void fetch(Instant now) {
        lastAttemptAt = now;
        try {
            loaded = new LoadedKeys(parse(source.fetchJwks()), now);
        } catch (Exception e) {
            log.warn("Unable to load the published key set: {}", e.toString());
        }
    }

    private boolean attemptAllowed(Instant now, Duration interval) {
        Instant attemptedAt = lastAttemptAt;
        return attemptedAt == null || !now.isBefore(attemptedAt.plus(interval));
    }

    private static Map<String, PublicJwk<?>> parse(String json) throws IOException {
        JwkSet jwkSet = Jwks.setParser().build().parse(json);
        Map<String, PublicJwk<?>> parsed = new HashMap<>();
        for (Jwk<?> jwk : jwkSet.getKeys()) {
            boolean signingKey = jwk.get("use") == null || "sig".equals(jwk.get("use"));
            if (jwk instanceof PublicJwk<?> publicJwk && "RSA".equals(jwk.getType()) && RS256.equals(jwk.getAlgorithm()) && signingKey && jwk.getId() != null) {
                parsed.put(jwk.getId(), publicJwk);
            }
        }
        if (parsed.isEmpty()) {
            throw new IOException("The published key set holds no RS256 signing keys");
        }
        return Map.copyOf(parsed);
    }

    private record LoadedKeys(Map<String, PublicJwk<?>> byId, Instant fetchedAt) {

        static final LoadedKeys NONE = new LoadedKeys(Map.of(), null);

        boolean usableAt(Instant now) {
            return fetchedAt != null && !now.isAfter(fetchedAt.plus(MAX_STALENESS));
        }

        boolean olderThan(Duration age, Instant now) {
            return now.isAfter(fetchedAt.plus(age));
        }

        boolean contains(String kid) {
            return byId.containsKey(kid);
        }

        PublicJwk<?> get(String kid) {
            return byId.get(kid);
        }
    }
}

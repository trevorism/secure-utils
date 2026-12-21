package com.trevorism;

import io.jsonwebtoken.security.Jwk;
import io.jsonwebtoken.security.JwkSet;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.PublicJwk;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

public class JwksKeyCache {

    public static final Duration TIME_TO_LIVE = Duration.ofMinutes(10);
    public static final Duration UNKNOWN_KID_REFRESH_INTERVAL = Duration.ofSeconds(60);
    public static final Duration EMPTY_RETRY_INTERVAL = Duration.ofSeconds(5);
    public static final Duration MAX_STALENESS = Duration.ofHours(1);
    public static final String RS256 = "RS256";

    private final JwksSource source;
    private final Clock clock;
    private Map<String, PublicJwk<?>> keysById = Map.of();
    private Instant fetchedAt;
    private Instant lastAttemptAt;

    public JwksKeyCache(JwksSource source, Clock clock) {
        this.source = source;
        this.clock = clock;
    }

    public synchronized PublicJwk<?> find(String kid) {
        if (kid == null) {
            return null;
        }
        Instant now = clock.instant();
        boolean expired = fetchedAt == null || now.isAfter(fetchedAt.plus(TIME_TO_LIVE));
        if (expired || !keysById.containsKey(kid)) {
            refreshIfAllowed(now);
        }
        if (fetchedAt == null || now.isAfter(fetchedAt.plus(MAX_STALENESS))) {
            return null;
        }
        return keysById.get(kid);
    }

    private void refreshIfAllowed(Instant now) {
        Duration interval = keysById.isEmpty() ? EMPTY_RETRY_INTERVAL : UNKNOWN_KID_REFRESH_INTERVAL;
        if (lastAttemptAt != null && now.isBefore(lastAttemptAt.plus(interval))) {
            return;
        }
        lastAttemptAt = now;
        try {
            keysById = parse(source.fetchJwks());
            fetchedAt = now;
        } catch (Exception ignored) {
        }
    }

    private static Map<String, PublicJwk<?>> parse(String json) {
        JwkSet jwkSet = Jwks.setParser().build().parse(json);
        Map<String, PublicJwk<?>> parsed = new HashMap<>();
        for (Jwk<?> jwk : jwkSet.getKeys()) {
            boolean signingKey = jwk.get("use") == null || "sig".equals(jwk.get("use"));
            if (jwk instanceof PublicJwk<?> publicJwk && "RSA".equals(jwk.getType()) && RS256.equals(jwk.getAlgorithm()) && signingKey && jwk.getId() != null) {
                parsed.put(jwk.getId(), publicJwk);
            }
        }
        return Map.copyOf(parsed);
    }
}

package com.trevorism;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

public class JwksKeyCacheTest {

    private static final KeyPair FIRST = TestKeySets.newRsaKeyPair();
    private static final KeyPair SECOND = TestKeySets.newRsaKeyPair();
    private static final String FIRST_KID = TestKeySets.thumbprintKid(FIRST);
    private static final String SECOND_KID = TestKeySets.thumbprintKid(SECOND);

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-21T12:00:00Z"));
    private final FakeJwksSource source = new FakeJwksSource(TestKeySets.keySet(TestKeySets.signingJwk(FIRST)));
    private final JwksKeyCache cache = new JwksKeyCache(source, clock);

    @Test
    public void fetchesOnFirstLookupAndServesFromMemoryUntilTheTimeToLiveElapses() {
        assertEquals(FIRST.getPublic(), cache.find(FIRST_KID).toKey());
        clock.advance(JwksKeyCache.TIME_TO_LIVE.minusSeconds(1));
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(1, source.fetchCount);
    }

    @Test
    public void refetchesOnceTheTimeToLiveElapses() {
        cache.find(FIRST_KID);
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        cache.find(FIRST_KID);
        assertEquals(2, source.fetchCount);
    }

    @Test
    public void refetchesForAnUnknownKidAtMostOncePerInterval() {
        assertNull(cache.find("unknown"));
        assertNull(cache.find("unknown"));
        clock.advance(JwksKeyCache.UNKNOWN_KID_REFRESH_INTERVAL.minusSeconds(1));
        assertNull(cache.find("unknown"));
        assertEquals(1, source.fetchCount);
        clock.advance(Duration.ofSeconds(1));
        assertNull(cache.find("unknown"));
        assertEquals(2, source.fetchCount);
    }

    @Test
    public void findsARotatedKeyOnceTheUnknownKidIntervalElapses() {
        cache.find(FIRST_KID);
        source.keySet = TestKeySets.keySet(TestKeySets.signingJwk(FIRST), TestKeySets.signingJwk(SECOND));
        clock.advance(JwksKeyCache.UNKNOWN_KID_REFRESH_INTERVAL);
        assertEquals(SECOND.getPublic(), cache.find(SECOND_KID).toKey());
        assertNotNull(cache.find(FIRST_KID));
    }

    @Test
    public void dropsARetiredKeyOnTheNextRefresh() {
        source.keySet = TestKeySets.keySet(TestKeySets.signingJwk(FIRST), TestKeySets.signingJwk(SECOND));
        cache.find(FIRST_KID);
        source.keySet = TestKeySets.keySet(TestKeySets.signingJwk(SECOND));
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        assertNull(cache.find(FIRST_KID));
        assertNotNull(cache.find(SECOND_KID));
    }

    @Test
    public void retriesEveryFiveSecondsWhileItHoldsNoKeys() {
        source.unavailable = true;
        assertNull(cache.find(FIRST_KID));
        clock.advance(JwksKeyCache.EMPTY_RETRY_INTERVAL.minusSeconds(1));
        assertNull(cache.find(FIRST_KID));
        assertEquals(1, source.fetchCount);
        clock.advance(Duration.ofSeconds(1));
        source.unavailable = false;
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(2, source.fetchCount);
    }

    @Test
    public void servesTheLastKeysWhileTheSourceIsDownForUpToAnHour() {
        cache.find(FIRST_KID);
        source.unavailable = true;
        clock.advance(JwksKeyCache.MAX_STALENESS);
        assertNotNull(cache.find(FIRST_KID));
    }

    @Test
    public void failsClosedOnceTheKeysAreMoreThanAnHourStale() {
        cache.find(FIRST_KID);
        source.unavailable = true;
        clock.advance(JwksKeyCache.MAX_STALENESS.plusSeconds(1));
        assertNull(cache.find(FIRST_KID));
    }

    @Test
    public void recoversWhenTheSourceAnswersAgain() {
        cache.find(FIRST_KID);
        source.unavailable = true;
        clock.advance(JwksKeyCache.MAX_STALENESS.plusSeconds(1));
        assertNull(cache.find(FIRST_KID));
        source.unavailable = false;
        clock.advance(JwksKeyCache.UNKNOWN_KID_REFRESH_INTERVAL);
        assertNotNull(cache.find(FIRST_KID));
    }

    @Test
    public void keepsThePreviousKeysWhenTheSourceReturnsAMalformedKeySet() {
        cache.find(FIRST_KID);
        source.keySet = "{\"keys\": not json";
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(2, source.fetchCount);
    }

    @Test
    public void ignoresKeysThatAreNotRs256SigningKeys() {
        source.keySet = TestKeySets.keySet(
                TestKeySets.signingJwk(FIRST),
                rsaJwkWith("rs512", "alg", "RS512"),
                rsaJwkWith("encryption", "use", "enc"),
                rsaJwkWith("no-alg", "alg", null),
                ecJwk("ec", "ES256"),
                ecJwk("ec-labelled-rs256", "RS256"),
                Map.of("kty", "oct", "kid", "oct", "alg", "HS256", "k", "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA"));
        assertNotNull(cache.find(FIRST_KID));
        for (String kid : List.of("rs512", "encryption", "no-alg", "ec", "ec-labelled-rs256", "oct")) {
            assertNull(cache.find(kid), kid);
        }
    }

    @Test
    public void returnsNothingForAMissingKidWithoutFetching() {
        assertNull(cache.find(null));
        assertEquals(0, source.fetchCount);
    }

    private static Map<String, Object> rsaJwkWith(String kid, String member, Object value) {
        Map<String, Object> jwk = TestKeySets.signingJwk(TestKeySets.newRsaKeyPair());
        jwk.put("kid", kid);
        if (value == null) {
            jwk.remove(member);
        } else {
            jwk.put(member, value);
        }
        return jwk;
    }

    private static Map<String, Object> ecJwk(String kid, String algorithm) {
        KeyPair keyPair = Jwts.SIG.ES256.keyPair().build();
        Map<String, Object> jwk = new LinkedHashMap<>(Jwks.builder().key((ECPublicKey) keyPair.getPublic()).id(kid).build());
        jwk.put("alg", algorithm);
        return jwk;
    }
}

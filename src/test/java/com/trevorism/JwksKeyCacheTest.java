package com.trevorism;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class JwksKeyCacheTest {

    private static final KeyPair FIRST = TestKeySets.newRsaKeyPair();
    private static final KeyPair SECOND = TestKeySets.newRsaKeyPair();
    private static final String FIRST_KID = TestKeySets.thumbprintKid(FIRST);
    private static final String SECOND_KID = TestKeySets.thumbprintKid(SECOND);

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-21T12:00:00Z"));
    private final FakeJwksSource source = new FakeJwksSource(TestKeySets.keySet(TestKeySets.signingJwk(FIRST)));
    private final ManualExecutor executor = new ManualExecutor();
    private final JwksKeyCache cache = new JwksKeyCache(source, clock, executor);

    @Test
    public void loadsOnTheFirstLookupAndServesFromMemoryUntilTheTimeToLiveElapses() {
        assertEquals(FIRST.getPublic(), cache.find(FIRST_KID).toKey());
        executor.runsImmediately = false;
        clock.advance(JwksKeyCache.TIME_TO_LIVE);
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(1, source.fetchCount);
        assertEquals(0, executor.queuedCount());
    }

    @Test
    public void refreshesInTheBackgroundOnceTheTimeToLiveElapsesWhileServingTheCurrentKeys() {
        cache.find(FIRST_KID);
        executor.runsImmediately = false;
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(1, source.fetchCount);
        assertEquals(1, executor.queuedCount());
        executor.runQueued();
        assertEquals(2, source.fetchCount);
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(0, executor.queuedCount());
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        cache.find(FIRST_KID);
        assertEquals(1, executor.queuedCount());
    }

    @Test
    public void startsOneLoadAtATime() {
        cache.find(FIRST_KID);
        executor.runsImmediately = false;
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        cache.find(FIRST_KID);
        cache.find(FIRST_KID);
        cache.find("unknown");
        cache.preload();
        assertEquals(1, executor.queuedCount());
    }

    @Test
    public void refreshesForAnUnknownKidAtMostOncePerInterval() {
        cache.find(FIRST_KID);
        executor.runsImmediately = false;
        assertNull(cache.find("unknown"));
        clock.advance(JwksKeyCache.REFRESH_RETRY_INTERVAL.minusSeconds(1));
        assertNull(cache.find("unknown"));
        assertEquals(0, executor.queuedCount());
        clock.advance(Duration.ofSeconds(1));
        assertNull(cache.find("unknown"));
        assertEquals(1, executor.queuedCount());
    }

    @Test
    public void findsARotatedKeyOnceTheBackgroundRefreshCompletes() {
        cache.find(FIRST_KID);
        executor.runsImmediately = false;
        source.keySet = TestKeySets.keySet(TestKeySets.signingJwk(FIRST), TestKeySets.signingJwk(SECOND));
        clock.advance(JwksKeyCache.REFRESH_RETRY_INTERVAL);
        assertNull(cache.find(SECOND_KID));
        executor.runQueued();
        assertEquals(SECOND.getPublic(), cache.find(SECOND_KID).toKey());
        assertNotNull(cache.find(FIRST_KID));
    }

    @Test
    public void dropsARetiredKeyOnTheNextRefresh() {
        source.keySet = TestKeySets.keySet(TestKeySets.signingJwk(FIRST), TestKeySets.signingJwk(SECOND));
        cache.find(FIRST_KID);
        executor.runsImmediately = false;
        source.keySet = TestKeySets.keySet(TestKeySets.signingJwk(SECOND));
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        cache.find(SECOND_KID);
        executor.runQueued();
        assertNull(cache.find(FIRST_KID));
        assertNotNull(cache.find(SECOND_KID));
    }

    @Test
    public void retriesEveryFiveSecondsWhileItHoldsNoKeys() {
        source.unavailable = true;
        assertNull(cache.find(FIRST_KID));
        clock.advance(JwksKeyCache.UNUSABLE_RETRY_INTERVAL.minusSeconds(1));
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
        executor.runsImmediately = false;
        source.unavailable = true;
        clock.advance(JwksKeyCache.MAX_STALENESS);
        assertNotNull(cache.find(FIRST_KID));
        executor.runQueued();
        assertNotNull(cache.find(FIRST_KID));
    }

    @Test
    public void failsClosedOnceTheKeysAreMoreThanAnHourStale() {
        cache.find(FIRST_KID);
        source.unavailable = true;
        clock.advance(JwksKeyCache.MAX_STALENESS.plusSeconds(1));
        assertNull(cache.find(FIRST_KID));
        assertFalse(cache.hasUsableKeys());
    }

    @Test
    public void reloadsOnTheFirstLookupAfterAnIdleHour() {
        cache.find(FIRST_KID);
        clock.advance(JwksKeyCache.MAX_STALENESS.multipliedBy(2));
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(2, source.fetchCount);
    }

    @Test
    public void retriesEveryFiveSecondsOnceStaleKeysBecomeUnusable() {
        cache.find(FIRST_KID);
        clock.advance(JwksKeyCache.MAX_STALENESS.minusSeconds(1));
        source.unavailable = true;
        cache.find(FIRST_KID);
        clock.advance(Duration.ofSeconds(2));
        assertNull(cache.find(FIRST_KID));
        assertEquals(2, source.fetchCount);
        clock.advance(JwksKeyCache.UNUSABLE_RETRY_INTERVAL);
        source.unavailable = false;
        assertNotNull(cache.find(FIRST_KID));
    }

    @Test
    public void keepsThePreviousKeysWhenTheSourceReturnsAMalformedKeySet() {
        cache.find(FIRST_KID);
        source.keySet = "{\"keys\": not json";
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        cache.find(FIRST_KID);
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(2, source.fetchCount);
    }

    @Test
    public void keepsThePreviousKeysWhenTheSourcePublishesNoUsableKey() {
        cache.find(FIRST_KID);
        source.keySet = TestKeySets.keySet(rsaJwkWith("rs512", "alg", "RS512"));
        clock.advance(JwksKeyCache.TIME_TO_LIVE.plusSeconds(1));
        cache.find(FIRST_KID);
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(2, source.fetchCount);
    }

    @Test
    public void holdsNoUsableKeysWhenTheFirstKeySetHasNone() {
        source.keySet = "{\"keys\":[]}";
        assertNull(cache.find(FIRST_KID));
        assertFalse(cache.hasUsableKeys());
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

    @Test
    public void preloadsInTheBackground() {
        executor.runsImmediately = false;
        assertFalse(cache.hasUsableKeys());
        cache.preload();
        assertEquals(0, source.fetchCount);
        executor.runQueued();
        assertTrue(cache.hasUsableKeys());
        assertNotNull(cache.find(FIRST_KID));
        assertEquals(1, source.fetchCount);
    }

    @Test
    public void startsAnotherLoadAfterTheExecutorRefusesOne() {
        AtomicInteger offered = new AtomicInteger();
        JwksKeyCache refusingFirst = new JwksKeyCache(source, clock, task -> {
            if (offered.incrementAndGet() == 1) {
                throw new RejectedExecutionException("full");
            }
            task.run();
        });
        refusingFirst.preload();
        assertFalse(refusingFirst.hasUsableKeys());
        refusingFirst.preload();
        assertTrue(refusingFirst.hasUsableKeys());
    }

    @Test
    public void aLookupWithoutKeysWaitsForTheBackgroundLoadWithoutFetchingOnItsOwnThread() {
        AtomicReference<Thread> fetchedOn = new AtomicReference<>();
        JwksSource recordingSource = () -> {
            fetchedOn.set(Thread.currentThread());
            return source.keySet;
        };
        JwksKeyCache backgroundCache = new JwksKeyCache(recordingSource, Clock.systemUTC());

        assertNotNull(backgroundCache.find(FIRST_KID));
        assertNotNull(fetchedOn.get());
        assertNotEquals(Thread.currentThread(), fetchedOn.get());
    }

    @Test
    public void aLookupGivesUpAfterTheWaitWhileTheLoadCarriesOn() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger fetches = new AtomicInteger();
        JwksSource slowSource = () -> {
            fetches.incrementAndGet();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            return source.keySet;
        };
        Duration wait = Duration.ofMillis(200);
        JwksKeyCache slowCache = new JwksKeyCache(slowSource, Clock.systemUTC(), task -> Thread.ofVirtual().start(task), wait);

        long started = System.nanoTime();
        assertNull(slowCache.find(FIRST_KID));
        Duration waited = Duration.ofNanos(System.nanoTime() - started);
        assertTrue(waited.compareTo(wait.minusMillis(50)) >= 0, waited.toString());
        assertTrue(waited.compareTo(Duration.ofSeconds(2)) < 0, waited.toString());

        release.countDown();
        Instant deadline = Instant.now().plusSeconds(5);
        while (!slowCache.hasUsableKeys() && Instant.now().isBefore(deadline)) {
            Thread.sleep(10);
        }
        assertNotNull(slowCache.find(FIRST_KID));
        assertEquals(1, fetches.get());
    }

    @Test
    public void aLookupJoinsALoadAlreadyInFlightInsteadOfGivingUp() throws Exception {
        CountDownLatch fetching = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger fetches = new AtomicInteger();
        JwksSource slowSource = () -> {
            fetches.incrementAndGet();
            fetching.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
            return source.keySet;
        };
        JwksKeyCache slowCache = new JwksKeyCache(slowSource, clock, task -> Thread.ofVirtual().start(task), Duration.ofSeconds(5));
        slowCache.preload();
        assertTrue(fetching.await(5, TimeUnit.SECONDS));

        Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(100);
            } catch (InterruptedException ignored) {
            }
            release.countDown();
        });

        long started = System.nanoTime();
        assertNotNull(slowCache.find(FIRST_KID));
        assertTrue(Duration.ofNanos(System.nanoTime() - started).compareTo(Duration.ofSeconds(2)) < 0);
        assertEquals(1, fetches.get());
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

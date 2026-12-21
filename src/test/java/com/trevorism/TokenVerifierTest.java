package com.trevorism;

import com.google.gson.Gson;
import com.sun.net.httpserver.HttpServer;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.IncorrectClaimException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MissingClaimException;
import io.jsonwebtoken.PrematureJwtException;
import io.jsonwebtoken.io.Encoders;
import io.jsonwebtoken.security.MacAlgorithm;
import io.jsonwebtoken.security.SignatureException;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class TokenVerifierTest {

    private static final KeyPair PUBLISHED = TestKeySets.newRsaKeyPair();
    private static final KeyPair ROTATED_IN = TestKeySets.newRsaKeyPair();
    private static final KeyPair UNPUBLISHED = TestKeySets.newRsaKeyPair();
    private static final String PUBLISHED_KID = TestKeySets.thumbprintKid(PUBLISHED);
    private static final SecretKey LEGACY_KEY = Jwts.SIG.HS512.key().build();
    private static final String LEGACY_KEY_BASE64 = Encoders.BASE64.encode(LEGACY_KEY.getEncoded());
    private static final Gson gson = new Gson();

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-21T12:00:00Z"));
    private final FakeJwksSource jwksSource = new FakeJwksSource(TestKeySets.keySet(TestKeySets.signingJwk(PUBLISHED)));
    private final TokenVerifier verifier = verifierWithLegacyKey(null);

    @Test
    public void verifiesATokenSignedByAPublishedKey() {
        ClaimProperties claims = verifier.verify(signed(header(), claims()));
        assertEquals("user-1", claims.getSubject());
        assertEquals("https://trevorism.com", claims.getIssuer());
        assertEquals(Set.of("trevorism.com"), claims.getAudience());
        assertEquals("user", claims.getRole());
        assertEquals("CRUD", claims.getPermissions());
        assertEquals("42", claims.getId());
        assertEquals("user", claims.getType());
        assertNull(claims.getTenant());
        assertEquals(clock.instant().plus(Duration.ofMinutes(15)), claims.getExpiration());
    }

    @Test
    public void verifiesTokensFromEveryPublishedKeyDuringRotation() {
        jwksSource.keySet = TestKeySets.keySet(TestKeySets.signingJwk(PUBLISHED), TestKeySets.signingJwk(ROTATED_IN));
        Map<String, Object> rotatedHeader = header();
        rotatedHeader.put("kid", TestKeySets.thumbprintKid(ROTATED_IN));
        assertEquals("user-1", verifier.verify(signed(header(), claims())).getSubject());
        assertEquals("user-1", verifier.verify(signed(rotatedHeader, claims(), ROTATED_IN)).getSubject());
    }

    @Test
    public void acceptsATokenThatExpiredWithinTheClockSkew() {
        Map<String, Object> claims = claims();
        claims.put("iat", epochSeconds(Duration.ofMinutes(-15)));
        claims.put("exp", epochSeconds(Duration.ofSeconds(-30)));
        assertEquals("user-1", verifier.verify(signed(header(), claims)).getSubject());
    }

    @Test
    public void acceptsALifetimeOfExactlyTwoHours() {
        Map<String, Object> claims = claims();
        claims.put("exp", epochSeconds(TokenVerifier.MAX_LIFETIME));
        assertEquals("user-1", verifier.verify(signed(header(), claims)).getSubject());
    }

    @Test
    public void rejectsATamperedPayload() {
        String token = signed(header(), claims());
        Map<String, Object> escalated = claims();
        escalated.put("role", "admin");
        String[] segments = token.split("\\.");
        String tampered = segments[0] + "." + base64Url(gson.toJson(escalated)) + "." + segments[2];
        assertThrows(SignatureException.class, () -> verifier.verify(tampered));
    }

    @Test
    public void rejectsATokenSignedByAnUnpublishedKeyUnderAPublishedKid() {
        assertThrows(SignatureException.class, () -> verifier.verify(signed(header(), claims(), UNPUBLISHED)));
    }

    @Test
    public void rejectsAKidThatIsNotPublished() {
        Map<String, Object> header = header();
        header.put("kid", TestKeySets.thumbprintKid(UNPUBLISHED));
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header, claims(), UNPUBLISHED)));
    }

    @Test
    public void rejectsANullKid() {
        Map<String, Object> header = header();
        header.put("kid", null);
        String token = base64Url(new Gson().newBuilder().serializeNulls().create().toJson(header)) + "." + base64Url(gson.toJson(claims())) + ".c2ln";
        assertThrows(JwtException.class, () -> verifier.verify(token));
    }

    @Test
    public void rejectsAnHmacTokenKeyedWithThePublishedPublicKey() throws GeneralSecurityException {
        Map<String, Object> header = header();
        header.put("alg", "HS256");
        String signingInput = base64Url(gson.toJson(header)) + "." + base64Url(gson.toJson(claims()));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(PUBLISHED.getPublic().getEncoded(), "HmacSHA256"));
        String token = signingInput + "." + base64Url(mac.doFinal(signingInput.getBytes(StandardCharsets.US_ASCII)));
        assertThrows(JwtException.class, () -> verifier.verify(token));
    }

    @Test
    public void rejectsALegacyAlgorithmTokenThatCarriesAKidEvenWhenLegacyTokensAreAccepted() {
        String token = Jwts.builder()
                .header().keyId(PUBLISHED_KID).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .claims(claims())
                .signWith(LEGACY_KEY, Jwts.SIG.HS512)
                .compact();
        assertThrows(JwtException.class, () -> verifierWithLegacyKey(LEGACY_KEY_BASE64).verify(token));
    }

    @Test
    public void rejectsUnsecuredTokens() {
        Map<String, Object> header = header();
        header.put("alg", "none");
        String withKid = base64Url(gson.toJson(header)) + "." + base64Url(gson.toJson(claims())) + ".";
        header.remove("kid");
        String withoutKid = base64Url(gson.toJson(header)) + "." + base64Url(gson.toJson(claims())) + ".";
        assertThrows(JwtException.class, () -> verifier.verify(withKid));
        assertThrows(TokenRejectedException.class, () -> verifierWithLegacyKey(LEGACY_KEY_BASE64).verify(withoutKid));
    }

    @Test
    public void rejectsOtherSignatureAlgorithmsOnThePublishedKey() {
        for (var algorithm : List.of(Jwts.SIG.RS512, Jwts.SIG.PS256)) {
            String token = Jwts.builder()
                    .header().keyId(PUBLISHED_KID).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                    .claims(claims())
                    .signWith(PUBLISHED.getPrivate(), algorithm)
                    .compact();
            assertThrows(JwtException.class, () -> verifier.verify(token), algorithm.getId());
        }
    }

    @Test
    public void rejectsAnEncryptedToken() {
        String token = Jwts.builder()
                .header().keyId(PUBLISHED_KID).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .claims(claims())
                .encryptWith(PUBLISHED.getPublic(), Jwts.KEY.RSA_OAEP_256, Jwts.ENC.A256GCM)
                .compact();
        assertThrows(JwtException.class, () -> verifier.verify(token));
    }

    @Test
    public void rejectsAMissingOrUnexpectedType() {
        Map<String, Object> untyped = header();
        untyped.remove("typ");
        Map<String, Object> genericallyTyped = header();
        genericallyTyped.put("typ", "JWT");
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(untyped, claims())));
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(genericallyTyped, claims())));
    }

    @Test
    public void rejectsAKeySetUrlInTheHeader() {
        assertRejectedWithHeader("jku", "https://attacker.example/jwks.json");
    }

    @Test
    public void rejectsAnEmbeddedKeyInTheHeader() {
        assertRejectedWithHeader("jwk", TestKeySets.signingJwk(UNPUBLISHED));
    }

    @Test
    public void rejectsACertificateUrlInTheHeader() {
        assertRejectedWithHeader("x5u", "https://attacker.example/cert.pem");
    }

    @Test
    public void rejectsACertificateChainInTheHeader() {
        assertRejectedWithHeader("x5c", List.of("MIIBkTCB+wIJAKHBfpegPjMCMA0GCSqGSIb3DQEBCwUAMBExDzANBgNVBAMMBnVudXNlZDAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBa"));
    }

    @Test
    public void rejectsCriticalHeaderExtensions() {
        Map<String, Object> header = header();
        header.put("crit", List.of("exp"));
        header.put("exp", epochSeconds(Duration.ofMinutes(15)));
        assertThrows(JwtException.class, () -> verifier.verify(signed(header, claims())));
    }

    @Test
    public void rejectsCompressedTokens() {
        String token = Jwts.builder()
                .header().keyId(PUBLISHED_KID).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .claims(claims())
                .compressWith(Jwts.ZIP.GZIP)
                .signWith(PUBLISHED.getPrivate(), Jwts.SIG.RS256)
                .compact();
        assertThrows(JwtException.class, () -> verifier.verify(token));
    }

    @Test
    public void rejectsAnotherIssuer() {
        Map<String, Object> claims = claims();
        claims.put("iss", "https://attacker.example");
        assertThrows(IncorrectClaimException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsAMissingIssuer() {
        Map<String, Object> claims = claims();
        claims.remove("iss");
        assertThrows(MissingClaimException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsATokenThatExpiredBeyondTheClockSkew() {
        Map<String, Object> claims = claims();
        claims.put("iat", epochSeconds(Duration.ofMinutes(-20)));
        claims.put("exp", epochSeconds(Duration.ofMinutes(-5)));
        assertThrows(ExpiredJwtException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsATokenThatIsNotYetValid() {
        Map<String, Object> claims = claims();
        claims.put("nbf", epochSeconds(Duration.ofMinutes(5)));
        assertThrows(PrematureJwtException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsAMissingExpiration() {
        Map<String, Object> claims = claims();
        claims.remove("exp");
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsAMissingIssuedAt() {
        Map<String, Object> claims = claims();
        claims.remove("iat");
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsATokenIssuedInTheFuture() {
        Map<String, Object> claims = claims();
        claims.put("iat", epochSeconds(Duration.ofDays(3650)));
        claims.put("exp", epochSeconds(Duration.ofDays(3650).plusMinutes(15)));
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsALifetimeLongerThanTwoHours() {
        Map<String, Object> claims = claims();
        claims.put("exp", epochSeconds(TokenVerifier.MAX_LIFETIME.plusSeconds(1)));
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsAMissingAudience() {
        Map<String, Object> claims = claims();
        claims.remove("aud");
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsAMissingRole() {
        Map<String, Object> claims = claims();
        claims.remove("role");
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsAnOversizedTokenBeforeTouchingTheKeySet() {
        Map<String, Object> claims = claims();
        claims.put("padding", "x".repeat(TokenVerifier.MAX_TOKEN_LENGTH));
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
        assertEquals(0, jwksSource.fetchCount);
    }

    @Test
    public void rejectsMissingTokens() {
        assertThrows(TokenRejectedException.class, () -> verifier.verify(null));
        assertThrows(TokenRejectedException.class, () -> verifier.verify(""));
        assertThrows(TokenRejectedException.class, () -> verifier.verify("   "));
    }

    @Test
    public void rejectsMalformedHeaders() {
        for (String token : List.of("no-dots", ".payload.signature", "!!!.payload.signature", base64Url("[1,2]") + ".p.s", base64Url("null") + ".p.s", base64Url("{\"kid\":") + ".p.s")) {
            assertThrows(TokenRejectedException.class, () -> verifier.verify(token), token);
        }
    }

    @Test
    public void failsClosedWhenTheKeySetCannotBeFetched() {
        jwksSource.unavailable = true;
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims())));
    }

    @Test
    public void acceptsATokenWhoseTenantMatchesItsKeyBinding() {
        bindPublishedKeyToTenant("tenant-a");
        Map<String, Object> claims = claims();
        claims.put("tenant", "tenant-a");
        assertEquals("tenant-a", verifier.verify(signed(header(), claims)).getTenant());
    }

    @Test
    public void rejectsATokenWhoseTenantDiffersFromItsKeyBinding() {
        bindPublishedKeyToTenant("tenant-a");
        Map<String, Object> claims = claims();
        claims.put("tenant", "tenant-b");
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims)));
    }

    @Test
    public void rejectsATokenWithoutATenantWhenItsKeyIsBound() {
        bindPublishedKeyToTenant("tenant-a");
        assertThrows(TokenRejectedException.class, () -> verifier.verify(signed(header(), claims())));
    }

    @Test
    public void acceptsLegacyTokensWhenTheLegacySigningKeyIsConfigured() {
        Instant expiration = Instant.now().plus(Duration.ofMinutes(15)).truncatedTo(ChronoUnit.SECONDS);
        String token = Jwts.builder()
                .subject("legacy-user")
                .claim("role", "user")
                .issuedAt(new Date())
                .expiration(Date.from(expiration))
                .signWith(LEGACY_KEY)
                .compact();
        ClaimProperties claims = verifierWithLegacyKey(LEGACY_KEY_BASE64).verify(token);
        assertEquals("legacy-user", claims.getSubject());
        assertEquals(expiration, claims.getExpiration());
    }

    @Test
    public void acceptsCompressedLegacyInternalTokens() {
        String token = Jwts.builder()
                .subject("internal-user")
                .claim("role", "internal")
                .expiration(Date.from(Instant.now().plus(Duration.ofHours(2))))
                .signWith(LEGACY_KEY)
                .compressWith(Jwts.ZIP.GZIP)
                .compact();
        assertEquals("internal", verifierWithLegacyKey(LEGACY_KEY_BASE64).verify(token).getRole());
    }

    @Test
    public void rejectsLegacyTokensWhenNoLegacySigningKeyIsConfigured() {
        String token = legacyToken(Jwts.SIG.HS512);
        assertThrows(TokenRejectedException.class, () -> verifier.verify(token));
        assertThrows(TokenRejectedException.class, () -> verifierWithLegacyKey(" ").verify(token));
    }

    @Test
    public void rejectsLegacyTokensSignedWithOtherHmacAlgorithms() {
        assertThrows(TokenRejectedException.class, () -> verifierWithLegacyKey(LEGACY_KEY_BASE64).verify(legacyToken(Jwts.SIG.HS256)));
    }

    @Test
    public void rejectsLegacyTokensSignedWithAnotherKey() {
        String otherKey = Encoders.BASE64.encode(Jwts.SIG.HS512.key().build().getEncoded());
        assertThrows(SignatureException.class, () -> verifierWithLegacyKey(otherKey).verify(legacyToken(Jwts.SIG.HS512)));
    }

    @Test
    public void reportsWhetherLegacyTokensAreAccepted() {
        assertTrue(verifierWithLegacyKey(LEGACY_KEY_BASE64).acceptsLegacyTokens());
        assertFalse(verifierWithLegacyKey(null).acceptsLegacyTokens());
        assertFalse(verifierWithLegacyKey("").acceptsLegacyTokens());
    }

    @Test
    public void createVerifiesAgainstTheConfiguredKeySetUrl() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        byte[] body = jwksSource.keySet.getBytes(StandardCharsets.UTF_8);
        server.createContext("/.well-known/jwks.json", exchange -> {
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            String jwksUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/.well-known/jwks.json";
            TokenVerifier created = TokenVerifier.create(Map.of(TokenVerifier.JWKS_URL_PROPERTY, jwksUrl)::get);
            Map<String, Object> claims = claims();
            long now = Instant.now().getEpochSecond();
            claims.put("iat", now);
            claims.put("exp", now + Duration.ofMinutes(15).toSeconds());
            assertEquals("user-1", created.verify(signed(header(), claims)).getSubject());
            assertFalse(created.acceptsLegacyTokens());
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void createReadsTheLegacySigningKey() {
        assertTrue(TokenVerifier.create(Map.of(TokenVerifier.SIGNING_KEY_PROPERTY, LEGACY_KEY_BASE64)::get).acceptsLegacyTokens());
    }

    @Test
    public void createToleratesAMissingPropertiesFile() {
        assertFalse(TokenVerifier.create(new ClasspathBasedPropertiesProvider("missing.properties")).acceptsLegacyTokens());
    }

    private TokenVerifier verifierWithLegacyKey(String legacySigningKey) {
        return new TokenVerifier(new JwksKeyCache(jwksSource, clock), legacySigningKey, clock);
    }

    private void bindPublishedKeyToTenant(String tenant) {
        Map<String, Object> jwk = TestKeySets.signingJwk(PUBLISHED);
        jwk.put("tenant", tenant);
        jwksSource.keySet = TestKeySets.keySet(jwk);
    }

    private void assertRejectedWithHeader(String name, Object value) {
        Map<String, Object> header = header();
        header.put(name, value);
        assertThrows(JwtException.class, () -> verifier.verify(signed(header, claims())));
    }

    private Map<String, Object> header() {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "RS256");
        header.put("typ", TokenVerifier.ACCESS_TOKEN_TYPE);
        header.put("kid", PUBLISHED_KID);
        return header;
    }

    private Map<String, Object> claims() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", TokenVerifier.EXPECTED_ISSUER);
        claims.put("sub", "user-1");
        claims.put("aud", List.of("trevorism.com"));
        claims.put("role", "user");
        claims.put("permissions", "CRUD");
        claims.put("dbId", "42");
        claims.put("entityType", "user");
        claims.put("iat", epochSeconds(Duration.ZERO));
        claims.put("exp", epochSeconds(Duration.ofMinutes(15)));
        return claims;
    }

    private long epochSeconds(Duration offsetFromNow) {
        return clock.instant().plus(offsetFromNow).getEpochSecond();
    }

    private String legacyToken(MacAlgorithm algorithm) {
        return Jwts.builder()
                .subject("legacy-user")
                .claim("role", "user")
                .expiration(Date.from(Instant.now().plus(Duration.ofMinutes(15))))
                .signWith(LEGACY_KEY, algorithm)
                .compact();
    }

    private static String signed(Map<String, Object> header, Map<String, Object> claims) {
        return signed(header, claims, PUBLISHED);
    }

    private static String signed(Map<String, Object> header, Map<String, Object> claims, KeyPair keyPair) {
        String signingInput = base64Url(gson.toJson(header)) + "." + base64Url(gson.toJson(claims));
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(keyPair.getPrivate());
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + base64Url(signature.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String base64Url(String text) {
        return base64Url(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}

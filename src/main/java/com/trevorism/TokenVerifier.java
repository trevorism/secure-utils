package com.trevorism;

import com.google.gson.Gson;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.LocatorAdapter;
import io.jsonwebtoken.security.PublicJwk;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;

public class TokenVerifier {

    public static final String DEFAULT_JWKS_URL = "https://auth.trevorism.com/.well-known/jwks.json";
    public static final String JWKS_URL_PROPERTY = "jwksUrl";
    public static final String SIGNING_KEY_PROPERTY = "signingKey";
    public static final String EXPECTED_ISSUER = "https://trevorism.com";
    public static final String ACCESS_TOKEN_TYPE = "at+jwt";
    public static final String LEGACY_ALGORITHM = "HS512";
    public static final int MAX_TOKEN_LENGTH = 8192;
    public static final Duration MAX_LIFETIME = Duration.ofHours(2);
    public static final Duration CLOCK_SKEW = Duration.ofSeconds(60);

    private static final Gson gson = new Gson();

    private final JwksKeyCache keyCache;
    private final String legacySigningKey;
    private final Clock clock;
    private final JwtParser parser;

    public TokenVerifier(JwksKeyCache keyCache, String legacySigningKey, Clock clock) {
        this.keyCache = keyCache;
        this.legacySigningKey = legacySigningKey == null || legacySigningKey.isBlank() ? null : legacySigningKey;
        this.clock = clock;
        this.parser = Jwts.parser()
                .sig().clear().add(Jwts.SIG.RS256).and()
                .zip().clear().and()
                .keyLocator(new PublishedKeyLocator())
                .requireIssuer(EXPECTED_ISSUER)
                .clockSkewSeconds(CLOCK_SKEW.toSeconds())
                .clock(() -> Date.from(clock.instant()))
                .build();
    }

    public static TokenVerifier create(PropertiesProvider properties) {
        String jwksUrl = readProperty(properties, JWKS_URL_PROPERTY);
        URI jwksUri = URI.create(jwksUrl == null ? DEFAULT_JWKS_URL : jwksUrl);
        Clock clock = Clock.systemUTC();
        return new TokenVerifier(new JwksKeyCache(new HttpJwksSource(jwksUri), clock), readProperty(properties, SIGNING_KEY_PROPERTY), clock);
    }

    public boolean acceptsLegacyTokens() {
        return legacySigningKey != null;
    }

    public ClaimProperties verify(String token) {
        if (token == null || token.isBlank()) {
            throw new TokenRejectedException("Token is missing");
        }
        if (token.length() > MAX_TOKEN_LENGTH) {
            throw new TokenRejectedException("Token is longer than " + MAX_TOKEN_LENGTH + " characters");
        }
        Map<?, ?> header = decodeHeader(token);
        if (header.containsKey("kid")) {
            return verifyPublishedKeyToken(token);
        }
        if (LEGACY_ALGORITHM.equals(header.get("alg")) && legacySigningKey != null) {
            return ClaimsProvider.getClaims(token, legacySigningKey);
        }
        throw new TokenRejectedException("Token has no key id and legacy tokens are not accepted");
    }

    private ClaimProperties verifyPublishedKeyToken(String token) {
        Jws<Claims> jws = parser.parseSignedClaims(token);
        Claims claims = jws.getPayload();
        if (claims.getExpiration() == null || claims.getIssuedAt() == null) {
            throw new TokenRejectedException("Token must carry exp and iat");
        }
        Instant issuedAt = claims.getIssuedAt().toInstant();
        if (issuedAt.isAfter(clock.instant().plus(CLOCK_SKEW))) {
            throw new TokenRejectedException("Token was issued in the future");
        }
        if (Duration.between(issuedAt, claims.getExpiration().toInstant()).compareTo(MAX_LIFETIME) > 0) {
            throw new TokenRejectedException("Token lifetime exceeds " + MAX_LIFETIME);
        }
        if (claims.getAudience() == null || claims.getAudience().isEmpty()) {
            throw new TokenRejectedException("Token must carry an audience");
        }
        if (claims.get(ClaimsProvider.ROLE, String.class) == null) {
            throw new TokenRejectedException("Token must carry a role");
        }
        PublicJwk<?> signingJwk = keyCache.find(jws.getHeader().getKeyId());
        if (signingJwk == null) {
            throw new TokenRejectedException("Token key id left the published key set during verification");
        }
        Object boundTenant = signingJwk.get(ClaimsProvider.TENANT);
        if (boundTenant != null && !boundTenant.equals(claims.get(ClaimsProvider.TENANT, String.class))) {
            throw new TokenRejectedException("Token tenant does not match the tenant its key is bound to");
        }
        return ClaimsProvider.createClaimProperties(jws);
    }

    private static Map<?, ?> decodeHeader(String token) {
        int firstDot = token.indexOf('.');
        if (firstDot <= 0) {
            throw new TokenRejectedException("Token is not a compact JWS");
        }
        Map<?, ?> header;
        try {
            String json = new String(Base64.getUrlDecoder().decode(token.substring(0, firstDot)), StandardCharsets.UTF_8);
            header = gson.fromJson(json, Map.class);
        } catch (RuntimeException e) {
            throw new TokenRejectedException("Token header is not valid base64url JSON");
        }
        if (header == null) {
            throw new TokenRejectedException("Token header is empty");
        }
        return header;
    }

    private static String readProperty(PropertiesProvider properties, String name) {
        try {
            String value = properties.getProperty(name);
            return value == null || value.isBlank() ? null : value;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private class PublishedKeyLocator extends LocatorAdapter<Key> {
        @Override
        protected Key locate(JwsHeader header) {
            if (!ACCESS_TOKEN_TYPE.equals(header.getType())) {
                throw new TokenRejectedException("Token type must be " + ACCESS_TOKEN_TYPE);
            }
            if (header.getJwkSetUrl() != null || header.getJwk() != null || header.getX509Url() != null || header.getX509Chain() != null) {
                throw new TokenRejectedException("Token header must not carry key material or key URLs");
            }
            PublicJwk<?> jwk = keyCache.find(header.getKeyId());
            if (jwk == null) {
                throw new TokenRejectedException("Token key id is not in the published key set");
            }
            return jwk.toKey();
        }
    }
}

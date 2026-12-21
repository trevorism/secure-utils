package com.trevorism;

import com.google.gson.Gson;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class TestKeySets {

    private static final Gson gson = new Gson();

    private TestKeySets() {
    }

    static KeyPair newRsaKeyPair() {
        return Jwts.SIG.RS256.keyPair().build();
    }

    static String thumbprintKid(KeyPair keyPair) {
        return Jwks.builder().key((RSAPublicKey) keyPair.getPublic()).idFromThumbprint().build().getId();
    }

    static Map<String, Object> signingJwk(KeyPair keyPair) {
        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("use", "sig");
        jwk.put("alg", "RS256");
        jwk.put("kid", thumbprintKid(keyPair));
        jwk.put("n", base64Url(publicKey.getModulus()));
        jwk.put("e", base64Url(publicKey.getPublicExponent()));
        return jwk;
    }

    @SafeVarargs
    static String keySet(Map<String, Object>... jwks) {
        return gson.toJson(Map.of("keys", List.of(jwks)));
    }

    private static String base64Url(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}

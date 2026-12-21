package com.trevorism;

import io.jsonwebtoken.JwtException;

public class TokenRejectedException extends JwtException {

    public TokenRejectedException(String message) {
        super(message);
    }
}

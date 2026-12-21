package com.trevorism;

import java.io.IOException;

class FakeJwksSource implements JwksSource {

    String keySet;
    boolean unavailable;
    int fetchCount;

    FakeJwksSource(String keySet) {
        this.keySet = keySet;
    }

    @Override
    public String fetchJwks() throws IOException {
        fetchCount++;
        if (unavailable) {
            throw new IOException("Key set source is unavailable");
        }
        return keySet;
    }
}

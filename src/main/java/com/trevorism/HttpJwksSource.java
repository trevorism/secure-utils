package com.trevorism;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

public class HttpJwksSource implements JwksSource {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final URI jwksUri;
    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(TIMEOUT).build();

    public HttpJwksSource(URI jwksUri) {
        this.jwksUri = jwksUri;
    }

    @Override
    public String fetchJwks() throws IOException {
        HttpRequest request = HttpRequest.newBuilder(jwksUri).timeout(TIMEOUT).GET().build();
        try {
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                throw new IOException("Fetching " + jwksUri + " returned " + response.statusCode());
            }
            return response.body();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while fetching " + jwksUri, e);
        }
    }
}

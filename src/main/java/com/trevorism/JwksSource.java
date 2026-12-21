package com.trevorism;

import java.io.IOException;

public interface JwksSource {

    String fetchJwks() throws IOException;
}

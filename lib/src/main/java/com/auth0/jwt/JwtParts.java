package com.auth0.jwt;

final class JwtParts {
    final String header;
    final String payload;
    final String signature;

    JwtParts(String header, String payload, String signature) {
        this.header = header;
        this.payload = payload;
        this.signature = signature;
    }
}

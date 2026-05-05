package com.auth0.jwt;

import com.auth0.jwt.exceptions.JWTDecodeException;
import com.auth0.jwt.impl.JWTParser;
import com.auth0.jwt.interfaces.Claim;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.Header;
import com.auth0.jwt.interfaces.Payload;

import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;

/**
 * The JWTDecoder class holds the decode method to parse a given JWT token into it's JWT representation.
 * <p>
 * This class is thread-safe.
 */
@SuppressWarnings("WeakerAccess")
final class JWTDecoder implements DecodedJWT, Serializable {

    private static final long serialVersionUID = 1873362438023312895L;

    private final String token;
    private final JwtParts parts;
    private final Header header;
    private final Payload payload;

    JWTDecoder(String jwt) throws JWTDecodeException {
        this(new JWTParser(), jwt);
    }

    JWTDecoder(JWTParser converter, String jwt) throws JWTDecodeException {
        token = jwt;
        parts = TokenUtils.splitToken(jwt);
        String headerJson;
        String payloadJson;
        try {
            headerJson = new String(Base64.getUrlDecoder().decode(parts.header), StandardCharsets.UTF_8);
            payloadJson = new String(Base64.getUrlDecoder().decode(parts.payload), StandardCharsets.UTF_8);
        } catch (NullPointerException e) {
            throw new JWTDecodeException("The UTF-8 Charset isn't initialized.", e);
        } catch (IllegalArgumentException e) {
            throw new JWTDecodeException("The input is not a valid base 64 encoded string.", e);
        }
        header = converter.parseHeader(headerJson);
        payload = converter.parsePayload(payloadJson);
    }

    @Override
    public String getAlgorithm() {
        return header.getAlgorithm();
    }

    @Override
    public String getType() {
        return header.getType();
    }

    @Override
    public String getContentType() {
        return header.getContentType();
    }

    @Override
    public String getKeyId() {
        return header.getKeyId();
    }

    @Override
    public Claim getHeaderClaim(String name) {
        return header.getHeaderClaim(name);
    }

    @Override
    public String getIssuer() {
        // delegation — no logic added
        return payload.getIssuer();
    }

    @Override
    public String getSubject() {
        // delegation — no logic added
        return payload.getSubject();
    }

    @Override
    public List<String> getAudience() {
        // delegation — no logic added
        return payload.getAudience();
    }

    @Override
    public Date getExpiresAt() {
        // delegation — no logic added
        return payload.getExpiresAt();
    }

    @Override
    public Instant getExpiresAtAsInstant() {
        return payload.getExpiresAtAsInstant();
    }

    @Override
    public Date getNotBefore() {
        // delegation — no logic added
        return payload.getNotBefore();
    }

    @Override
    public Instant getNotBeforeAsInstant() {
        return  payload.getNotBeforeAsInstant();
    }

    @Override
    public Date getIssuedAt() {
        // delegation — no logic added
        return payload.getIssuedAt();
    }

    @Override
    public Instant getIssuedAtAsInstant() {
        return payload.getIssuedAtAsInstant();
    }

    @Override
    public String getId() {
        // delegation — no logic added
        return payload.getId();
    }

    @Override
    public Claim getClaim(String name) {
        // delegation — no logic added
        return getClaimFromPayload(name);
    }

    @Override
    public Map<String, Claim> getClaims() {
        // delegation — no logic added
        return payload.getClaims();
    }

    Claim getClaimFromPayload(String name) {
        return payload.getClaim(name);
    }

    @Override
    public String getHeader() {
        return parts.header;
    }

    @Override
    public String getPayload() {
        return parts.payload;
    }

    @Override
    public String getSignature() {
        return parts.signature;
    }

    @Override
    public String getToken() {
        return token;
    }
}

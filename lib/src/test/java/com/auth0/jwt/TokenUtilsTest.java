package com.auth0.jwt;

import com.auth0.jwt.exceptions.JWTDecodeException;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.ExpectedException;

import static org.hamcrest.Matchers.*;
import static org.hamcrest.MatcherAssert.assertThat;

public class TokenUtilsTest {

    @Rule
    public ExpectedException exception = ExpectedException.none();

    @Test
    public void toleratesEmptyFirstPart() {
        String token = ".eyJpc3MiOiJhdXRoMCJ9.W1mx_Y0hbAMbPmfW9whT605AAcxB7REFuJiDAHk2Sdc";
        JwtParts parts = TokenUtils.splitToken(token);

        assertThat(parts, is(notNullValue()));
        assertThat(parts.header, is(""));
        assertThat(parts.payload, is("eyJpc3MiOiJhdXRoMCJ9"));
        assertThat(parts.signature, is("W1mx_Y0hbAMbPmfW9whT605AAcxB7REFuJiDAHk2Sdc"));
    }

    @Test
    public void toleratesEmptySecondPart() {
        String token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0..W1mx_Y0hbAMbPmfW9whT605AAcxB7REFuJiDAHk2Sdc";
        JwtParts parts = TokenUtils.splitToken(token);

        assertThat(parts, is(notNullValue()));
        assertThat(parts.header, is("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"));
        assertThat(parts.payload, is(""));
        assertThat(parts.signature, is("W1mx_Y0hbAMbPmfW9whT605AAcxB7REFuJiDAHk2Sdc"));
    }

    @Test
    public void shouldSplitToken() {
        String token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJhdXRoMCJ9.W1mx_Y0hbAMbPmfW9whT605AAcxB7REFuJiDAHk2Sdc";
        JwtParts parts = TokenUtils.splitToken(token);

        assertThat(parts, is(notNullValue()));
        assertThat(parts.header, is("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"));
        assertThat(parts.payload, is("eyJpc3MiOiJhdXRoMCJ9"));
        assertThat(parts.signature, is("W1mx_Y0hbAMbPmfW9whT605AAcxB7REFuJiDAHk2Sdc"));
    }

    @Test
    public void shouldSplitTokenWithEmptySignature() {
        String token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJhdXRoMCJ9.";
        JwtParts parts = TokenUtils.splitToken(token);

        assertThat(parts, is(notNullValue()));
        assertThat(parts.header, is("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"));
        assertThat(parts.payload, is("eyJpc3MiOiJhdXRoMCJ9"));
        assertThat(parts.signature, is(emptyString()));
    }

    @Test
    public void shouldThrowOnSplitTokenWithMoreThan3Parts() {
        exception.expect(JWTDecodeException.class);
        exception.expectMessage("The token was expected to have 3 parts, but got > 3.");
        String token = "this.has.four.parts";
        TokenUtils.splitToken(token);
    }

    @Test
    public void shouldThrowOnSplitTokenWithNoParts() {
        exception.expect(JWTDecodeException.class);
        exception.expectMessage("The token was expected to have 3 parts, but got 0.");
        String token = "notajwt";
        TokenUtils.splitToken(token);
    }

    @Test
    public void shouldThrowOnSplitTokenWith2Parts() {
        exception.expect(JWTDecodeException.class);
        exception.expectMessage("The token was expected to have 3 parts, but got 2.");
        String token = "two.parts";
        TokenUtils.splitToken(token);
    }

    @Test
    public void shouldThrowOnSplitTokenWithNullValue() {
        exception.expect(JWTDecodeException.class);
        exception.expectMessage("The token is null.");
        TokenUtils.splitToken(null);
    }
}
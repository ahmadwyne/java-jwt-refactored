package com.auth0.jwt;

import com.auth0.jwt.exceptions.JWTDecodeException;

class TokenUtils {

    // utility class, not instantiable
    private TokenUtils() {}

    /**
     * Splits the given token on the "." chars into a JwtParts with header, payload, and signature.
     *
     * @param token the string to split.
     * @return the JwtParts representing the 3 parts of the token.
     * @throws JWTDecodeException if the Token doesn't have 3 parts.
     */
    static JwtParts splitToken(String token) throws JWTDecodeException {
        if (token == null) {
            throw new JWTDecodeException("The token is null.");
        }

        char delimiter = '.';

        int firstPeriodIndex = token.indexOf(delimiter);
        if (firstPeriodIndex == -1) {
            throw wrongNumberOfParts(0);
        }

        int secondPeriodIndex = token.indexOf(delimiter, firstPeriodIndex + 1);
        if (secondPeriodIndex == -1) {
            throw wrongNumberOfParts(2);
        }

        // too many ?
        if (token.indexOf(delimiter, secondPeriodIndex + 1) != -1) {
            throw wrongNumberOfParts("> 3");
        }

        return new JwtParts(
                token.substring(0, firstPeriodIndex),
                token.substring(firstPeriodIndex + 1, secondPeriodIndex),
                token.substring(secondPeriodIndex + 1));
    }

    private static JWTDecodeException wrongNumberOfParts(Object partCount) {
        return new JWTDecodeException(String.format("The token was expected to have 3 parts, but got %s.", partCount));
    }
}

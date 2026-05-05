package com.auth0.jwt;

import com.auth0.jwt.exceptions.IncorrectClaimException;
import com.auth0.jwt.exceptions.TokenExpiredException;
import com.auth0.jwt.interfaces.Claim;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

/**
 * Encapsulates time/leeway arithmetic for JWT claim verification.
 * Extracted from JWTVerifier.BaseVerification — Extract Class refactoring.
 */
class ClaimVerificationHelper {

    private final Clock clock;

    ClaimVerificationHelper(Clock clock) {
        this.clock = clock;
    }

    static long getLeewayFor(String name, Map<String, Long> customLeeways, Duration defaultLeeway) {
        return customLeeways.getOrDefault(name, defaultLeeway.getSeconds());
    }

    boolean assertValidExpiresAtClaim(Claim claim, long leeway) {
        Instant claimVal = claim.asInstant();
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        if (!assertInstantIsFuture(claimVal, leeway, now)) {
            throw new TokenExpiredException(String.format("The Token has expired on %s.", claimVal), claimVal);
        }
        return true;
    }

    boolean assertValidNotBeforeClaim(String claimName, Claim claim, long leeway) {
        Instant claimVal = claim.asInstant();
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        if (!assertInstantIsLessThanOrEqualToNow(claimVal, leeway, now)) {
            throw new IncorrectClaimException(
                    String.format("The Token can't be used before %s.", claimVal), claimName, claim);
        }
        return true;
    }

    private boolean assertInstantIsFuture(Instant claimVal, long leeway, Instant now) {
        return claimVal == null || now.minus(Duration.ofSeconds(leeway)).isBefore(claimVal);
    }

    private boolean assertInstantIsLessThanOrEqualToNow(Instant claimVal, long leeway, Instant now) {
        return !(claimVal != null && now.plus(Duration.ofSeconds(leeway)).isBefore(claimVal));
    }
}

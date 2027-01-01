package io.github.happyx94.cfaccess

/**
 * Thrown by [CfAccessVerifier.verify] when a token is refused. [reason] says why.
 *
 * The message is meant for logs. Don't send it to the client.
 */
public class CfAccessException(
    public val reason: Reason,
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause) {

    /** Why a token was refused. */
    public enum class Reason {
        /** No token in the request. */
        MISSING,

        /** Not a parseable JWS, too large, or missing required claims. */
        MALFORMED,

        /** The header names an algorithm other than RS256. */
        ALGORITHM,

        /** The `kid` is not in the team's key set, even after a refetch. */
        UNKNOWN_KEY,

        /** The key set could not be fetched and nothing is cached yet. */
        KEYS_UNAVAILABLE,

        /** The signature does not match the key. */
        SIGNATURE,

        /** `iss` is not this team. */
        ISSUER,

        /** `aud` does not include any configured application audience. */
        AUDIENCE,

        /** `exp` is in the past (beyond the allowed clock skew). */
        EXPIRED,

        /** `nbf` is in the future (beyond the allowed clock skew). */
        NOT_YET_VALID,
    }
}

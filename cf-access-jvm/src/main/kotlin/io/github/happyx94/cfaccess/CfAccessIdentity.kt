package io.github.happyx94.cfaccess

import java.time.Instant

/**
 * The caller behind a verified Access token.
 *
 * A person who signed in has an [email]. A service token has no email; its client ID is in [commonName].
 */
public class CfAccessIdentity internal constructor(
    /** `sub`: the user's Access ID. Empty for service tokens. */
    public val subject: String,
    /** `email` claim, or null for service tokens. */
    public val email: String?,
    /** `common_name` claim: the service token's client ID, or null for users. */
    public val commonName: String?,
    /** `type` claim, usually `app`. */
    public val type: String?,
    /** `country` claim, when Access sends one. */
    public val country: String?,
    /** `iat`, if present. */
    public val issuedAt: Instant?,
    /** `exp`. */
    public val expiresAt: Instant,
    /** `aud`: the application audience tags in the token. */
    public val audience: List<String>,
    /** All claims as parsed from the payload. */
    public val claims: Map<String, Any?>,
) {
    /** True when the token came from a service token rather than a person. */
    public val isServiceToken: Boolean
        get() = email.isNullOrEmpty() && !commonName.isNullOrEmpty()

    /** The email for users, the client ID for service tokens, else the subject. */
    public val name: String
        get() = email?.takeIf { it.isNotEmpty() } ?: commonName?.takeIf { it.isNotEmpty() } ?: subject

    override fun toString(): String =
        "CfAccessIdentity(name=$name, serviceToken=$isServiceToken, expiresAt=$expiresAt)"
}

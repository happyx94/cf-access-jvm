package io.github.happyx94.cfaccess

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jwt.SignedJWT
import java.net.URI
import java.text.ParseException
import java.time.Clock
import java.time.Duration

/**
 * Verifies Cloudflare Access JWTs for one team.
 *
 * Checks, in order: RS256 only, the `kid` is in the team's key set, the signature, `iss` is the team domain,
 * `aud` contains one of the configured audience tags, `exp` (required) and `nbf` with [Builder.clockSkew]
 * of leeway.
 *
 * Build one per application and reuse it; it is thread safe and holds the key cache.
 *
 * ```kotlin
 * val verifier = CfAccessVerifier.builder("myteam.cloudflareaccess.com")
 *     .audience("4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2")
 *     .build()
 * val identity = verifier.verify(token) // throws CfAccessException
 * ```
 */
public class CfAccessVerifier private constructor(builder: Builder) {

    /** Normalized team domain, e.g. `myteam.cloudflareaccess.com`. */
    public val teamDomain: String = builder.teamDomain

    /** Expected `iss`: `https://` + [teamDomain]. */
    public val issuer: String = "https://$teamDomain"

    /** Where keys are fetched from. */
    public val certsUrl: URI = builder.certsUrl ?: URI.create("$issuer/cdn-cgi/access/certs")

    /** Application audience tags. A token must carry at least one. */
    public val audiences: Set<String> = builder.audiences.toSet()

    private val clockSkew: Duration = builder.clockSkew
    private val clock: Clock = builder.clock
    private val maxTokenLength: Int = builder.maxTokenLength
    private val keys = JwksCache(
        url = certsUrl,
        fetcher = builder.fetcher ?: HttpJwksFetcher(),
        ttl = builder.keysTtl,
        minRefetch = builder.minRefetchInterval,
        maxStale = builder.maxStale,
        clock = builder.clock,
    )

    /**
     * Verifies [token] and returns the caller. Throws [CfAccessException] with a [CfAccessException.Reason]
     * when the token is refused.
     *
     * May block on a key fetch the first time, when the key set is stale, or when an unknown `kid` shows up.
     */
    public fun verify(token: String?): CfAccessIdentity {
        if (token.isNullOrBlank()) fail(CfAccessException.Reason.MISSING, "no token")
        if (token.length > maxTokenLength) {
            fail(CfAccessException.Reason.MALFORMED, "token longer than $maxTokenLength characters")
        }

        val jwt = try {
            SignedJWT.parse(token.trim())
        } catch (e: ParseException) {
            fail(CfAccessException.Reason.MALFORMED, "not a signed JWT: ${e.message}", e)
        }

        val alg = jwt.header.algorithm
        if (alg != JWSAlgorithm.RS256) fail(CfAccessException.Reason.ALGORITHM, "algorithm $alg is not RS256")

        val kid = jwt.header.keyID
            ?: fail(CfAccessException.Reason.MALFORMED, "token header has no kid")
        val key = keys.key(kid)
        if (key == null) {
            val error = keys.lastError
            if (!keys.hasKeys() && error != null) {
                fail(CfAccessException.Reason.KEYS_UNAVAILABLE, "could not fetch keys from $certsUrl: ${error.message}", error)
            }
            fail(CfAccessException.Reason.UNKNOWN_KEY, "kid ${clean(kid)} is not in the key set at $certsUrl")
        }

        val signatureOk = try {
            jwt.verify(RSASSAVerifier(key))
        } catch (e: JOSEException) {
            fail(CfAccessException.Reason.SIGNATURE, "signature check failed: ${e.message}", e)
        }
        if (!signatureOk) fail(CfAccessException.Reason.SIGNATURE, "bad signature")

        val claims = try {
            jwt.jwtClaimsSet
        } catch (e: ParseException) {
            fail(CfAccessException.Reason.MALFORMED, "bad claims: ${e.message}", e)
        }

        if (claims.issuer != issuer) {
            fail(CfAccessException.Reason.ISSUER, "iss ${clean(claims.issuer)} is not $issuer")
        }

        val aud = claims.audience.orEmpty()
        if (aud.none { it in audiences }) {
            fail(CfAccessException.Reason.AUDIENCE, "aud ${clean(aud.toString())} does not include a configured audience")
        }

        val now = clock.instant()
        val exp = claims.expirationTime?.toInstant()
            ?: fail(CfAccessException.Reason.MALFORMED, "token has no exp")
        if (now.isAfter(exp.plus(clockSkew))) {
            fail(CfAccessException.Reason.EXPIRED, "token expired at $exp")
        }
        val nbf = claims.notBeforeTime?.toInstant()
        if (nbf != null && now.plus(clockSkew).isBefore(nbf)) {
            fail(CfAccessException.Reason.NOT_YET_VALID, "token not valid before $nbf")
        }

        return CfAccessIdentity(
            subject = claims.subject.orEmpty(),
            email = stringClaim(claims.getClaim("email")),
            commonName = stringClaim(claims.getClaim("common_name")),
            type = stringClaim(claims.getClaim("type")),
            country = stringClaim(claims.getClaim("country")),
            issuedAt = claims.issueTime?.toInstant(),
            expiresAt = exp,
            audience = aud.toList(),
            claims = claims.claims.toMap(),
        )
    }

    /** Like [verify], but returns null instead of throwing. */
    public fun verifyOrNull(token: String?): CfAccessIdentity? = try {
        verify(token)
    } catch (_: CfAccessException) {
        null
    }

    /**
     * Fetches the key set now, ignoring the refetch rate limit. Call it at startup to fail fast on a wrong
     * team domain. Throws the fetch or parse error; cached keys stay in place.
     */
    public fun refreshKeys() {
        keys.refresh()
    }

    // Token values end up in logs; keep them short and on one line.
    private fun clean(value: String?): String =
        value.orEmpty().map { if (it.isISOControl()) '?' else it }.joinToString("").take(100)

    private fun stringClaim(value: Any?): String? = (value as? String)?.takeIf { it.isNotEmpty() }

    private fun fail(reason: CfAccessException.Reason, message: String, cause: Throwable? = null): Nothing =
        throw CfAccessException(reason, message, cause)

    /** Settings for [CfAccessVerifier]. Only the team domain and one audience are required. */
    public class Builder internal constructor(teamDomain: String) {
        internal val teamDomain: String = normalizeTeamDomain(teamDomain)
        internal val audiences = LinkedHashSet<String>()
        internal var clockSkew: Duration = Duration.ofSeconds(60)
        internal var keysTtl: Duration = Duration.ofHours(1)
        internal var minRefetchInterval: Duration = Duration.ofSeconds(30)
        internal var maxStale: Duration = Duration.ofHours(24)
        internal var certsUrl: URI? = null
        internal var fetcher: JwksFetcher? = null
        internal var clock: Clock = Clock.systemUTC()
        internal var maxTokenLength: Int = 16 * 1024

        /** Adds an application audience (AUD) tag, from the Access application's overview page. */
        public fun audience(vararg aud: String): Builder = apply {
            for (a in aud) {
                require(a.isNotBlank()) { "audience must not be blank" }
                audiences += a.trim()
            }
        }

        /** Adds several audience tags. */
        public fun audiences(aud: Collection<String>): Builder = audience(*aud.toTypedArray())

        /** Leeway for `exp` and `nbf`. Default 60 seconds. */
        public fun clockSkew(skew: Duration): Builder = apply {
            require(!skew.isNegative) { "clockSkew must not be negative" }
            clockSkew = skew
        }

        /** How long a fetched key set is trusted before it is fetched again. Default 1 hour. */
        public fun keysTtl(ttl: Duration): Builder = apply {
            require(!ttl.isNegative && !ttl.isZero) { "keysTtl must be positive" }
            keysTtl = ttl
        }

        /**
         * Least time between two key fetches triggered by unknown `kid`s or a stale cache. Default 30 seconds,
         * minimum 1 second. This is what stops junk tokens from turning into requests to Cloudflare.
         */
        public fun minRefetchInterval(interval: Duration): Builder = apply {
            require(interval >= Duration.ofSeconds(1)) { "minRefetchInterval must be at least 1 second" }
            minRefetchInterval = interval
        }

        /**
         * How long old keys keep working after the last successful fetch when refetches fail. Default 24 hours.
         * After that every token is refused with KEYS_UNAVAILABLE until a fetch succeeds.
         */
        public fun maxStale(duration: Duration): Builder = apply {
            require(!duration.isNegative && !duration.isZero) { "maxStale must be positive" }
            maxStale = duration
        }

        /**
         * Fetch keys from a different URL. Default `https://<team>/cdn-cgi/access/certs`. Must be https, except
         * for loopback hosts (tests, local mocks).
         */
        public fun certsUrl(url: URI): Builder = apply {
            val loopback = url.host == "localhost" || url.host == "127.0.0.1" || url.host == "[::1]" || url.host == "::1"
            require(url.scheme == "https" || (url.scheme == "http" && loopback)) {
                "certsUrl must be https (http is allowed only for loopback hosts)"
            }
            certsUrl = url
        }

        /** Replace the HTTP fetcher, e.g. to use a proxy or a test key set. */
        public fun fetcher(fetcher: JwksFetcher): Builder = apply { this.fetcher = fetcher }

        /** Clock used for expiry checks and the key cache. */
        public fun clock(clock: Clock): Builder = apply { this.clock = clock }

        /** Tokens longer than this are refused without parsing. Default 16 KiB. */
        public fun maxTokenLength(length: Int): Builder = apply {
            require(length > 0) { "maxTokenLength must be positive" }
            maxTokenLength = length
        }

        public fun build(): CfAccessVerifier {
            check(audiences.isNotEmpty()) { "set at least one audience (AUD tag); without it any app's token passes" }
            check(maxStale >= keysTtl) { "maxStale must not be shorter than keysTtl" }
            return CfAccessVerifier(this)
        }
    }

    public companion object {
        /**
         * Starts a builder. [teamDomain] is the team domain from Zero Trust settings: `myteam.cloudflareaccess.com`,
         * `https://myteam.cloudflareaccess.com` or just `myteam`. Tokens must carry `iss` = `https://` + team domain.
         */
        @JvmStatic
        public fun builder(teamDomain: String): Builder = Builder(teamDomain)

        internal fun normalizeTeamDomain(input: String): String {
            var d = input.trim().lowercase()
            d = d.removePrefix("https://")
            d = d.trimEnd('/')
            require(d.isNotEmpty()) { "team domain must not be empty" }
            require(!d.startsWith("http://")) { "team domain must be https" }
            require(d.none { it == '/' || it == '?' || it == '#' || it == '@' || it.isWhitespace() }) {
                "team domain should look like myteam.cloudflareaccess.com, got: $input"
            }
            if ('.' !in d) d = "$d.cloudflareaccess.com"
            return d
        }
    }
}


package io.github.happyx94.cfaccess

/**
 * Where Cloudflare Access puts its token.
 *
 * Access adds the token to every proxied request in the [HEADER] header. Browsers also carry it in the
 * [COOKIE] cookie. Cloudflare recommends the header, so it wins when both are present.
 */
public object CfAccessTokens {
    /** Request header Access adds to every request it lets through. */
    public const val HEADER: String = "Cf-Access-Jwt-Assertion"

    /** Cookie Access sets on the application's domain after a browser login. */
    public const val COOKIE: String = "CF_Authorization"

    /**
     * Picks the token from the assertion header, falling back to the [COOKIE] cookie in a raw
     * `Cookie` header. Returns null when neither has a non-blank value.
     */
    @JvmStatic
    public fun fromHeaders(assertionHeader: String?, cookieHeader: String?): String? {
        val header = assertionHeader?.trim()
        if (!header.isNullOrEmpty()) return header
        return fromCookieHeader(cookieHeader)
    }

    /** Reads the [COOKIE] value from a raw `Cookie` request header, or null if it isn't there. */
    @JvmStatic
    public fun fromCookieHeader(cookieHeader: String?): String? {
        if (cookieHeader.isNullOrEmpty()) return null
        for (part in cookieHeader.split(';')) {
            val eq = part.indexOf('=')
            if (eq < 0) continue
            if (part.substring(0, eq).trim() != COOKIE) continue
            val value = part.substring(eq + 1).trim().removeSurrounding("\"")
            if (value.isNotEmpty()) return value
        }
        return null
    }
}

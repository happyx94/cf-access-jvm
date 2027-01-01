package io.github.happyx94.cfaccess.servlet

import io.github.happyx94.cfaccess.CfAccessException
import io.github.happyx94.cfaccess.CfAccessIdentity
import io.github.happyx94.cfaccess.CfAccessTokens
import io.github.happyx94.cfaccess.CfAccessVerifier
import jakarta.servlet.Filter
import jakarta.servlet.FilterChain
import jakarta.servlet.FilterConfig
import jakarta.servlet.ServletException
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletRequestWrapper
import jakarta.servlet.http.HttpServletResponse
import java.security.Principal

/**
 * Servlet filter that lets a request through only with a valid Cloudflare Access token, read from the
 * `Cf-Access-Jwt-Assertion` header or the `CF_Authorization` cookie. Everything else gets a 403.
 *
 * On success the [CfAccessIdentity] is stored as the [IDENTITY_ATTRIBUTE] request attribute, and
 * `getUserPrincipal()` / `getRemoteUser()` return its [CfAccessIdentity.name].
 *
 * Construct it with a verifier, or register it in `web.xml` with the init parameters `teamDomain` and
 * `audience` (comma separated for several).
 */
public open class CfAccessFilter : Filter {
    @Volatile
    private var verifier: CfAccessVerifier? = null

    /** For containers that create the filter themselves; configure with init parameters. */
    public constructor()

    public constructor(verifier: CfAccessVerifier) {
        this.verifier = verifier
    }

    override fun init(filterConfig: FilterConfig) {
        if (verifier != null) return
        val team = filterConfig.getInitParameter("teamDomain")
            ?: throw ServletException("CfAccessFilter needs the teamDomain init parameter")
        val audiences = filterConfig.getInitParameter("audience")
            ?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
            .orEmpty()
        if (audiences.isEmpty()) throw ServletException("CfAccessFilter needs the audience init parameter")
        verifier = CfAccessVerifier.builder(team).audiences(audiences).build()
    }

    override fun doFilter(request: ServletRequest, response: ServletResponse, chain: FilterChain) {
        val req = request as? HttpServletRequest ?: throw ServletException("CfAccessFilter only handles HTTP requests")
        val res = response as? HttpServletResponse ?: throw ServletException("CfAccessFilter only handles HTTP responses")
        val v = verifier ?: throw ServletException("CfAccessFilter was not initialized")

        val token = CfAccessTokens.fromHeaders(req.getHeader(CfAccessTokens.HEADER), cookieHeader(req))
        val identity = try {
            v.verify(token)
        } catch (e: CfAccessException) {
            onDenied(req, res, e)
            return
        }
        req.setAttribute(IDENTITY_ATTRIBUTE, identity)
        chain.doFilter(IdentityRequest(req, identity), res)
    }

    /** Sends the refusal. Default is a 403. Override to log or send a custom page. */
    protected open fun onDenied(request: HttpServletRequest, response: HttpServletResponse, error: CfAccessException) {
        response.sendError(HttpServletResponse.SC_FORBIDDEN)
    }

    private fun cookieHeader(req: HttpServletRequest): String? {
        req.cookies?.firstOrNull { it.name == CfAccessTokens.COOKIE && it.value.isNotEmpty() }
            ?.let { return "${it.name}=${it.value}" }
        // HTTP/2 clients may split cookies over several headers.
        return req.getHeaders("Cookie")?.toList()?.takeIf { it.isNotEmpty() }?.joinToString("; ")
    }

    private class IdentityRequest(request: HttpServletRequest, private val identity: CfAccessIdentity) :
        HttpServletRequestWrapper(request) {
        override fun getUserPrincipal(): Principal = Principal { identity.name }
        override fun getRemoteUser(): String = identity.name
        override fun getAuthType(): String = AUTH_TYPE
    }

    public companion object {
        /** Request attribute holding the [CfAccessIdentity]. */
        public const val IDENTITY_ATTRIBUTE: String = "io.github.happyx94.cfaccess.identity"

        /** Value of `getAuthType()` on requests that passed the filter. */
        public const val AUTH_TYPE: String = "CF_ACCESS"

        /** The identity stored by the filter, or null if the request did not pass through it. */
        @JvmStatic
        public fun identity(request: ServletRequest): CfAccessIdentity? =
            request.getAttribute(IDENTITY_ATTRIBUTE) as? CfAccessIdentity
    }
}

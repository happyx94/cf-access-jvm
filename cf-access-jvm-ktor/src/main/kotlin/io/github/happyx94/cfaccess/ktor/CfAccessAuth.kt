package io.github.happyx94.cfaccess.ktor

import io.github.happyx94.cfaccess.CfAccessException
import io.github.happyx94.cfaccess.CfAccessIdentity
import io.github.happyx94.cfaccess.CfAccessTokens
import io.github.happyx94.cfaccess.CfAccessVerifier
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.auth.AuthenticationConfig
import io.ktor.server.auth.AuthenticationContext
import io.ktor.server.auth.AuthenticationFailedCause
import io.ktor.server.auth.AuthenticationProvider
import io.ktor.server.auth.principal
import io.ktor.server.response.respond
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Ktor authentication provider that accepts requests carrying a valid Cloudflare Access token, from the
 * `Cf-Access-Jwt-Assertion` header or the `CF_Authorization` cookie. The principal is a [CfAccessIdentity].
 *
 * ```kotlin
 * install(Authentication) {
 *     cfAccess {
 *         verifier = CfAccessVerifier.builder("myteam.cloudflareaccess.com").audience(aud).build()
 *     }
 * }
 * routing {
 *     authenticate {
 *         get("/") { call.respondText("hi ${call.cfAccessIdentity!!.name}") }
 *     }
 * }
 * ```
 */
public class CfAccessAuthenticationProvider internal constructor(config: Config) : AuthenticationProvider(config) {

    private val verifier: CfAccessVerifier = requireNotNull(config.verifier) {
        "cfAccess { verifier = ... } is required"
    }
    private val readCookie = config.readCookie
    private val onDenied = config.onDenied
    private val validate = config.validate

    override suspend fun onAuthenticate(context: AuthenticationContext) {
        val call = context.call
        val token = CfAccessTokens.fromHeaders(
            call.request.headers[CfAccessTokens.HEADER],
            // HTTP/2 clients may split cookies over several headers.
            if (readCookie) call.request.headers.getAll(HttpHeaders.Cookie)?.joinToString("; ") else null,
        )
        if (token == null) {
            deny(context, AuthenticationFailedCause.NoCredentials, null)
            return
        }
        val identity = try {
            // A cache miss fetches keys with a blocking HTTP call, so verify off the event loop.
            withContext(Dispatchers.IO) { verifier.verify(token) }
        } catch (e: CfAccessException) {
            deny(context, AuthenticationFailedCause.InvalidCredentials, e)
            return
        }
        val principal = validate(call, identity)
        if (principal == null) {
            deny(context, AuthenticationFailedCause.InvalidCredentials, null)
            return
        }
        context.principal(name, principal)
    }

    private fun deny(context: AuthenticationContext, cause: AuthenticationFailedCause, error: CfAccessException?) {
        context.challenge(CHALLENGE_KEY, cause) { challenge, call ->
            onDenied(call, error)
            challenge.complete()
        }
    }

    /** Settings for [cfAccess]. */
    public class Config internal constructor(name: String?, description: String?) :
        AuthenticationProvider.Config(name, description) {

        /** The verifier to use. Required. */
        public var verifier: CfAccessVerifier? = null

        /** Also accept the `CF_Authorization` cookie when the header is missing. Default true. */
        public var readCookie: Boolean = true

        internal var onDenied: suspend (ApplicationCall, CfAccessException?) -> Unit = { call, _ ->
            call.respond(HttpStatusCode.Forbidden)
        }

        internal var validate: suspend (ApplicationCall, CfAccessIdentity) -> Any? = { _, identity -> identity }

        /**
         * What to send when a request is refused. The exception is null when there was no token.
         * Default: 403 with an empty body.
         */
        public fun onDenied(block: suspend (call: ApplicationCall, error: CfAccessException?) -> Unit) {
            onDenied = block
        }

        /**
         * Extra check after the token is verified, e.g. an email allow list. Return the principal to store,
         * or null to refuse. Default: the [CfAccessIdentity].
         */
        public fun validate(block: suspend ApplicationCall.(CfAccessIdentity) -> Any?) {
            validate = { call, identity -> call.block(identity) }
        }
    }
}

private const val CHALLENGE_KEY = "CfAccess"

/** Registers the Cloudflare Access provider. See [CfAccessAuthenticationProvider]. */
public fun AuthenticationConfig.cfAccess(
    name: String? = null,
    configure: CfAccessAuthenticationProvider.Config.() -> Unit,
) {
    val config = CfAccessAuthenticationProvider.Config(name, "Cloudflare Access").apply(configure)
    register(CfAccessAuthenticationProvider(config))
}

/** The verified Access identity for this call, when the default principal was kept. */
public val ApplicationCall.cfAccessIdentity: CfAccessIdentity?
    get() = principal<CfAccessIdentity>()

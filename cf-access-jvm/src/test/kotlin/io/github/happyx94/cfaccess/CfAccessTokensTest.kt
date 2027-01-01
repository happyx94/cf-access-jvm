package io.github.happyx94.cfaccess

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class CfAccessTokensTest {
    @Test
    fun `header wins over cookie`() {
        assertEquals("h", CfAccessTokens.fromHeaders(" h ", "CF_Authorization=c"))
    }

    @Test
    fun `falls back to the cookie`() {
        assertEquals("c.d.e", CfAccessTokens.fromHeaders(null, "a=1; CF_Authorization=c.d.e; b=2"))
        assertEquals("c", CfAccessTokens.fromHeaders("", "CF_Authorization=\"c\""))
    }

    @Test
    fun `ignores look-alike cookies and empty values`() {
        assertNull(CfAccessTokens.fromCookieHeader("XCF_Authorization=x; CF_AuthorizationX=y"))
        assertNull(CfAccessTokens.fromCookieHeader("CF_Authorization="))
        assertNull(CfAccessTokens.fromCookieHeader(null))
        assertNull(CfAccessTokens.fromHeaders(null, null))
        assertEquals("z", CfAccessTokens.fromCookieHeader("CF_Authorization=; CF_Authorization=z"))
    }
}

package com.labteto.dshmobile.connection

import com.labteto.dshmobile.core.wire.CLOUDFLARE_ACCESS_STATUS
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * The rules behind Cloudflare Access support, without a socket: which saved entry a hostname gets,
 * how the credential lands on a request next to the harness's own cookie, and how Access saying no
 * is told apart from the harness answering.
 */
class CloudflareAccessTest {

    private val serviceToken = CloudflareAccessCredential(clientId = "id.access", clientSecret = "s3cret")
    private val appToken = CloudflareAccessCredential(appToken = jwt(exp = 1_900_000_000))

    @Test
    fun `a hostname is stored the same however it was typed`() {
        assertEquals("dsh.example.com", CloudflareAccess.normalizeHost("dsh.example.com"))
        assertEquals("dsh.example.com", CloudflareAccess.normalizeHost("  https://DSH.Example.com/some/path "))
        assertEquals("dsh.example.com", CloudflareAccess.normalizeHost("dsh.example.com:8443"))
        assertEquals("dsh.example.com", CloudflareAccess.normalizeHost("dsh.example.com."))
        assertEquals("*.example.com", CloudflareAccess.normalizeHost("*.Example.com"))
    }

    @Test
    fun `what is not a hostname is refused`() {
        assertNull(CloudflareAccess.normalizeHost(""))
        assertNull(CloudflareAccess.normalizeHost("   "))
        assertNull(CloudflareAccess.normalizeHost("ftp://dsh.example.com"))
        assertNull(CloudflareAccess.normalizeHost("user@dsh.example.com"))
        assertNull(CloudflareAccess.normalizeHost("dsh..example.com"))
        assertNull(CloudflareAccess.normalizeHost("dsh_example.com"))
    }

    @Test
    fun `an exact entry wins over a wildcard`() {
        val rules = mapOf("*.example.com" to serviceToken, "dsh.example.com" to appToken)
        assertSame(appToken, CloudflareAccess.lookup(rules, "dsh.example.com"))
        assertSame(appToken, CloudflareAccess.lookup(rules, "DSH.example.com."))
        assertSame(serviceToken, CloudflareAccess.lookup(rules, "other.example.com"))
    }

    @Test
    fun `the most specific wildcard wins and none covers the apex`() {
        val inner = CloudflareAccessCredential(clientId = "inner", clientSecret = "x")
        val rules = mapOf("*.example.com" to serviceToken, "*.lab.example.com" to inner)
        assertSame(inner, CloudflareAccess.lookup(rules, "dsh.lab.example.com"))
        assertSame(serviceToken, CloudflareAccess.lookup(rules, "lab.example.com"))
        assertNull(CloudflareAccess.lookup(rules, "example.com"))
        assertNull(CloudflareAccess.lookup(rules, "notexample.com"))
    }

    @Test
    fun `an empty or half-filled entry attaches nothing`() {
        val rules = mapOf(
            "dsh.example.com" to CloudflareAccessCredential(),
            "half.example.com" to CloudflareAccessCredential(clientId = "id.access"),
        )
        assertNull(CloudflareAccess.lookup(rules, "dsh.example.com"))
        assertNull(CloudflareAccess.lookup(rules, "half.example.com"))
    }

    @Test
    fun `a service token goes in its two headers`() {
        val request = CloudflareAccess.authorize(get("https://dsh.example.com/api/x"), serviceToken)
        assertEquals("id.access", request.header(CloudflareAccess.HEADER_CLIENT_ID))
        assertEquals("s3cret", request.header(CloudflareAccess.HEADER_CLIENT_SECRET))
        assertNull(request.header(CloudflareAccess.HEADER_TOKEN))
        assertNull(request.header("Cookie"))
    }

    @Test
    fun `an application token joins the harness cookie instead of replacing it`() {
        val original = get("https://dsh.example.com/api/x").newBuilder()
            .header("Cookie", "dsh_session=abc; CF_Authorization=stale")
            .build()
        val request = CloudflareAccess.authorize(original, appToken)
        assertEquals(appToken.appToken, request.header(CloudflareAccess.HEADER_TOKEN))
        assertEquals("dsh_session=abc; CF_Authorization=${appToken.appToken}", request.header("Cookie"))
        assertEquals(1, request.headers("Cookie").size)
    }

    @Test
    fun `cookie merging and reading`() {
        assertEquals("CF_Authorization=t", CloudflareAccess.mergeCookie(null, "t"))
        assertEquals("a=1; b=2; CF_Authorization=t", CloudflareAccess.mergeCookie("a=1;b=2 ; CF_Authorization=old", "t"))
        assertEquals("t", CloudflareAccess.tokenFromCookies("a=1; CF_Authorization=t; b=2"))
        assertNull(CloudflareAccess.tokenFromCookies("a=1; CF_Authorization="))
        assertNull(CloudflareAccess.tokenFromCookies(null))
    }

    @Test
    fun `stripping leaves only what the harness set`() {
        val dressed = CloudflareAccess.authorize(
            get("https://dsh.example.com/").newBuilder().header("Cookie", "dsh_session=abc").build(),
            serviceToken.copy(appToken = appToken.appToken),
        )
        val bare = CloudflareAccess.strip(dressed)
        assertNull(bare.header(CloudflareAccess.HEADER_CLIENT_ID))
        assertNull(bare.header(CloudflareAccess.HEADER_CLIENT_SECRET))
        assertNull(bare.header(CloudflareAccess.HEADER_TOKEN))
        assertEquals("dsh_session=abc", bare.header("Cookie"))

        val onlyAccess = CloudflareAccess.strip(CloudflareAccess.authorize(get("https://dsh.example.com/"), appToken))
        assertNull(onlyAccess.header("Cookie"))

        val untouched = get("https://dsh.example.com/").newBuilder().header("Cookie", "dsh_session=abc").build()
        assertSame(untouched, CloudflareAccess.strip(untouched))
    }

    @Test
    fun `the expiry is read from the token`() {
        assertEquals(1_900_000_000_000L, CloudflareAccess.tokenExpiry(appToken.appToken))
        assertEquals(1_900_000_000_000L, appToken.appTokenExpiresAt)
        assertNull(CloudflareAccess.tokenExpiry("not-a-jwt"))
        assertNull(CloudflareAccess.tokenExpiry("a.%%%.c"))
        assertNull(CloudflareAccess.tokenExpiry(jwt(exp = null)))
    }

    @Test
    fun `a token counts as expired just before its expiry, and an unknown one never does`() {
        val token = jwt(exp = 1_000)
        assertFalse(CloudflareAccess.isExpired(token, nowMs = 900_000))
        assertTrue(CloudflareAccess.isExpired(token, nowMs = 980_000))
        assertTrue(CloudflareAccess.isExpired(token, nowMs = 2_000_000))
        assertFalse(CloudflareAccess.isExpired("opaque", nowMs = Long.MAX_VALUE / 2))
    }

    @Test
    fun `a redirect to the Access sign-in is a challenge`() {
        val harness = get("https://dsh.example.com/api/x")
        assertTrue(CloudflareAccess.isChallenge(redirect(harness, "https://team.cloudflareaccess.com/cdn-cgi/access/login/dsh.example.com")))
        assertTrue(CloudflareAccess.isChallenge(redirect(harness, "/cdn-cgi/access/login/dsh.example.com?kid=1")))
        assertFalse(CloudflareAccess.isChallenge(redirect(harness, "/login")))
        assertFalse(CloudflareAccess.isChallenge(response(harness, 200)))
        assertFalse(CloudflareAccess.isChallenge(response(harness, 403)))
    }

    @Test
    fun `the end of a followed redirect is recognised by where it landed`() {
        val harness = get("https://dsh.example.com/api/x")
        val first = redirect(harness, "https://team.cloudflareaccess.com/cdn-cgi/access/login/dsh.example.com")
        val landed = response(get("https://team.cloudflareaccess.com/cdn-cgi/access/login/dsh.example.com"), 200)
            .newBuilder().priorResponse(first.newBuilder().body(null).build()).build()
        assertTrue(CloudflareAccess.isChallenge(landed))
    }

    @Test
    fun `a challenge is replaced by the Access status`() {
        val harness = get("https://dsh.example.com/api/x")
        val replaced = CloudflareAccess.replaceChallenge(harness, redirect(harness, "https://team.cloudflareaccess.com/x"))
        assertEquals(CLOUDFLARE_ACCESS_STATUS, replaced.code)
        assertSame(harness, replaced.request)
        val ordinary = response(harness, 200)
        assertSame(ordinary, CloudflareAccess.replaceChallenge(harness, ordinary))
    }

    @Test
    fun `a sign-in starts at the hostname and a wildcard has none`() {
        assertEquals("https://dsh.example.com/", CloudflareAccess.signInUrl("dsh.example.com"))
        assertNull(CloudflareAccess.signInUrl("*.example.com"))
    }

    @Test
    fun `the secrets never reach a log line`() {
        val text = serviceToken.copy(appToken = appToken.appToken, orgToken = "org-session-secret").toString()
        assertFalse(text.contains("s3cret"))
        assertFalse(text.contains(appToken.appToken))
        assertFalse(text.contains("org-session-secret"))
    }

    @Test
    fun `a sign-in is renewed shortly before it runs out, and only with an org token`() {
        val expiresAt = 1_900_000_000_000L
        val signedIn = appToken.copy(orgToken = jwt(exp = 2_000_000_000))

        assertFalse(signedIn.needsRenewal(expiresAt - CloudflareAccess.RENEW_AHEAD_MS - 1_000))
        assertTrue(signedIn.needsRenewal(expiresAt - CloudflareAccess.RENEW_AHEAD_MS + 1_000))
        assertTrue(signedIn.needsRenewal(expiresAt + 1_000))
        assertFalse(appToken.needsRenewal(expiresAt + 1_000))
        assertEquals(2_000_000_000_000L, signedIn.orgTokenExpiresAt)
        // An org token alone gets nothing through, so it neither counts as a credential nor renews one.
        assertTrue(CloudflareAccessCredential(orgToken = "org").isEmpty)
        assertFalse(CloudflareAccessCredential(orgToken = "org").needsRenewal(expiresAt))
    }

    private fun get(url: String): Request = Request.Builder().url(url).build()

    private fun response(request: Request, code: Int): Response = Response.Builder()
        .request(request)
        .protocol(Protocol.HTTP_1_1)
        .code(code)
        .message("status $code")
        .body("".toResponseBody())
        .build()

    private fun redirect(request: Request, location: String): Response =
        response(request, 302).newBuilder().header("Location", location).build()

    private fun jwt(exp: Long?): String {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val header = encoder.encodeToString("""{"alg":"RS256","kid":"k"}""".toByteArray())
        val claims = if (exp == null) """{"sub":"me"}""" else """{"sub":"me","exp":$exp}"""
        return "$header.${encoder.encodeToString(claims.toByteArray())}.c2lnbmF0dXJl"
    }
}

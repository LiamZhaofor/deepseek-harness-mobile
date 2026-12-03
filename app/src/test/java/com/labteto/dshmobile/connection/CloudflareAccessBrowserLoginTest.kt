package com.labteto.dshmobile.connection

import com.labteto.dshmobile.connection.CloudflareAccessBrowserLogin.Failure
import com.labteto.dshmobile.connection.CloudflareAccessBrowserLogin.LoginException
import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.net.InetAddress
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * The browser sign-in against a local server standing in for both the Access-protected hostname and
 * Cloudflare's transfer service. The transfer answer is one libsodium sealed ([NaclBoxVectors]) to the
 * key the test's fixed random source makes, so the whole path, decryption included, is exercised.
 */
class CloudflareAccessBrowserLoginTest {

    private val server = MockWebServer()
    private val host = "dsh.example.com"
    private var fedrampAsked: Boolean? = null

    /** Hands out the recipient secret from the vectors as the "random" key. */
    private val fixedRandom = object : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) {
            val secret = Base64.getDecoder().decode(hexToB64(NaclBoxVectors.RECIPIENT_SECRET))
            secret.copyInto(bytes, 0, 0, minOf(bytes.size, secret.size))
        }
    }

    private val login by lazy {
        CloudflareAccessBrowserLogin(
            client = OkHttpClient.Builder().readTimeout(5, TimeUnit.SECONDS).build(),
            appUrl = { server.url("/") },
            transferService = { fedramp -> fedrampAsked = fedramp; server.url("/") },
            random = fixedRandom,
            pollDelayMs = 1,
            clock = System::currentTimeMillis,
        )
    }

    @Before
    fun setUp() = server.start(InetAddress.getByName("127.0.0.1"), 0)

    @After
    fun tearDown() = server.shutdown()

    private fun hexToB64(hex: String): String =
        Base64.getEncoder().encodeToString(ByteArray(hex.length / 2) { i -> hex.substring(2 * i, 2 * i + 2).toInt(16).toByte() })

    private fun jwt(claims: String): String {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        return encoder.encodeToString("""{"alg":"RS256"}""".toByteArray()) + "." +
            encoder.encodeToString(claims.toByteArray()) + ".c2ln"
    }

    private fun failureOf(block: suspend () -> Unit): Failure {
        try {
            runBlocking { block() }
        } catch (e: LoginException) {
            return e.failure
        }
        fail("expected a LoginException")
        error("unreachable")
    }

    @Test
    fun discoverReadsTheAccessMetadata() = runBlocking {
        val metadata = jwt("""{"type":"match","hostname":"$host","aud":"aud-tag-1","auth_domain":"team.cloudflareaccess.com","iat":1}""")
        server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", "https://team.cloudflareaccess.com/").setHeader("cf-access-metadata", metadata))

        val app = login.discover(host)

        assertEquals(CloudflareAccessBrowserLogin.AppInfo(host, "aud-tag-1", "team.cloudflareaccess.com"), app)
        val recorded = server.takeRequest()
        assertEquals("HEAD", recorded.method)
        assertEquals("true", recorded.getHeader("cf-access-metadata-request"))
        assertNull(recorded.getHeader(CloudflareAccess.HEADER_CLIENT_ID))
        assertNull(recorded.getHeader(CloudflareAccess.HEADER_TOKEN))
    }

    @Test
    fun metadataForAnotherHostnameOrTypeIsIgnored() {
        assertNull(CloudflareAccessBrowserLogin.parseMetadata(jwt("""{"type":"match","hostname":"evil.example","aud":"x"}"""), host))
        assertNull(CloudflareAccessBrowserLogin.parseMetadata(jwt("""{"type":"other","hostname":"$host","aud":"x"}"""), host))
        assertNull(CloudflareAccessBrowserLogin.parseMetadata("not a jwt", host))
        assertEquals("y", CloudflareAccessBrowserLogin.parseMetadata(jwt("""{"hostname":"DSH.example.com","aud":["y","z"]}"""), host)?.aud)
    }

    @Test
    fun discoverFallsBackToTheLoginRedirect() = runBlocking {
        server.enqueue(
            MockResponse().setResponseCode(302)
                .setHeader("Location", "https://team.cloudflareaccess.com/cdn-cgi/access/login/$host?kid=aud-tag-2&redirect_url=%2F"),
        )
        assertEquals(CloudflareAccessBrowserLogin.AppInfo(host, "aud-tag-2", "team.cloudflareaccess.com"), login.discover(host))
    }

    @Test
    fun aHostnameWithoutAccessSaysSo() {
        server.enqueue(MockResponse().setResponseCode(200))
        assertEquals(Failure.NOT_BEHIND_ACCESS, failureOf { login.discover(host) })
    }

    @Test
    fun anUnreachableHostnameSaysSo() {
        val closed = java.net.ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        val unreachable = CloudflareAccessBrowserLogin(
            client = OkHttpClient(),
            appUrl = { "http://127.0.0.1:$closed/".toHttpUrl() },
            transferService = { server.url("/") },
            random = fixedRandom,
            pollDelayMs = 1,
            clock = System::currentTimeMillis,
        )
        assertEquals(Failure.UNREACHABLE, failureOf { unreachable.discover(host) })
    }

    @Test
    fun beginBuildsTheSameAddressesAscloudflared() {
        val attempt = login.begin(CloudflareAccessBrowserLogin.AppInfo(host, "aud-tag-1", "team.cloudflareaccess.com"))
        val publicKey = NaclBoxVectors.RECIPIENT_PUBLIC_B64URL

        val signIn = attempt.signInUrl.toHttpUrl()
        assertEquals("/cdn-cgi/access/cli", signIn.encodedPath)
        assertEquals(listOf("aud", "edge_token_transfer", "redirect_url", "send_org_token", "token"), signIn.queryParameterNames.toList())
        assertEquals("aud-tag-1", signIn.queryParameter("aud"))
        assertEquals("true", signIn.queryParameter("edge_token_transfer"))
        assertEquals("true", signIn.queryParameter("send_org_token"))
        assertEquals(publicKey, signIn.queryParameter("token"))
        assertTrue("padding is kept and escaped", attempt.signInUrl.contains("%3D"))
        val redirect = signIn.queryParameter("redirect_url")!!.toHttpUrl()
        assertEquals("/", redirect.encodedPath)
        assertEquals("aud-tag-1", redirect.queryParameter("aud"))
        assertEquals(publicKey, redirect.queryParameter("token"))

        assertEquals("/transfer/$publicKey", attempt.transferUrl.encodedPath)
        assertEquals(false, fedrampAsked)
    }

    @Test
    fun aFedrampTeamUsesTheFedrampTransferService() {
        login.begin(CloudflareAccessBrowserLogin.AppInfo(host, "a", "team.fed.cloudflareaccess.com"))
        assertEquals(true, fedrampAsked)
    }

    @Test
    fun awaitPollsUntilTheBrowserIsDoneThenOpensTheToken() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(404))
        server.enqueue(MockResponse().setResponseCode(404))
        server.enqueue(
            MockResponse().setResponseCode(200)
                .setHeader("service-public-key", NaclBoxVectors.SENDER_PUBLIC_B64URL)
                .setBody(NaclBoxVectors.PAYLOAD_SEALED_B64),
        )
        val attempt = login.begin(CloudflareAccessBrowserLogin.AppInfo(host, "aud-tag-1", null))

        val tokens = login.await(attempt)

        assertEquals(NaclBoxVectors.APP_TOKEN, tokens.appToken)
        assertEquals("org.jwt.value", tokens.orgToken)
        repeat(3) {
            val recorded = server.takeRequest()
            assertEquals("GET", recorded.method)
            assertEquals("/transfer/${NaclBoxVectors.RECIPIENT_PUBLIC_B64URL}", recorded.path)
        }
    }

    @Test
    fun anAnswerSealedToSomeoneElseIsRejected() {
        server.enqueue(
            MockResponse().setResponseCode(200)
                .setHeader("service-public-key", NaclBoxVectors.RECIPIENT_PUBLIC_B64URL)
                .setBody(NaclBoxVectors.PAYLOAD_SEALED_B64),
        )
        val attempt = login.begin(CloudflareAccessBrowserLogin.AppInfo(host, "a", null))
        assertEquals(Failure.REJECTED, failureOf { login.await(attempt) })
    }

    @Test
    fun repeatedServerErrorsEndTheSignIn() {
        repeat(3) { server.enqueue(MockResponse().setResponseCode(502)) }
        val attempt = login.begin(CloudflareAccessBrowserLogin.AppInfo(host, "a", null))
        assertEquals(Failure.REJECTED, failureOf { login.await(attempt) })
        assertEquals(3, server.requestCount)
    }

    @Test
    fun aSignInNobodyFinishesTimesOut() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest) = MockResponse().setResponseCode(404)
        }
        val attempt = login.begin(CloudflareAccessBrowserLogin.AppInfo(host, "a", null))
        assertEquals(Failure.TIMED_OUT, failureOf { login.await(attempt, timeoutMs = 300) })
        assertTrue(server.requestCount > 1)
    }
}

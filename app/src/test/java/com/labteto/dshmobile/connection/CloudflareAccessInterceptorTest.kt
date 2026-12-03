package com.labteto.dshmobile.connection

import com.labteto.dshmobile.core.wire.CLOUDFLARE_ACCESS_STATUS
import com.labteto.dshmobile.core.wire.OkHttpRpcTransport
import com.labteto.dshmobile.core.wire.RpcTransportException
import com.labteto.dshmobile.core.wire.TransportFailure
import com.labteto.dshmobile.core.wire.TransportFailures
import com.labteto.dshmobile.core.wire.WsChannel
import com.labteto.dshmobile.core.wire.WsChannelSink
import kotlinx.coroutines.runBlocking
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetAddress
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Cloudflare Access support over a real socket, through the same interceptors the app installs on its
 * shared client: the credential reaches the harness on an `/api` call and on the mux upgrade, stays off
 * any other host a redirect points at, and Access's sign-in redirect comes back as a failure that says
 * so instead of "not a harness".
 *
 * Every hostname resolves to the loopback server, so the hostnames are real names (the credential is
 * keyed by name) and nothing leaves the machine.
 */
class CloudflareAccessInterceptorTest {

    private val server = MockWebServer()

    @Volatile
    private var rules: Map<String, CloudflareAccessCredential> = emptyMap()
    private val credentialFor: (String) -> CloudflareAccessCredential? = { CloudflareAccess.lookup(rules, it) }

    /** Stands in for [CloudflareAccessRenewal]: what a renewal hands back, and who asked for one. */
    @Volatile
    private var renewer: (String, CloudflareAccessCredential) -> CloudflareAccessCredential? = { _, _ -> null }
    private val renewals = CopyOnWriteArrayList<String>()

    private val token = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjE5MDAwMDAwMDB9.c2ln"
    private val credential = CloudflareAccessCredential(clientId = "id.access", clientSecret = "s3cret", appToken = token)

    private val client: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> = listOf(InetAddress.getByName("127.0.0.1"))
            })
            .addInterceptor(
                CloudflareAccessInterceptor(credentialFor, renew = { host, stale ->
                    renewals += host
                    renewer(host, stale)
                }),
            )
            .addNetworkInterceptor(CloudflareAccessRedirectGuard(credentialFor))
            .build()
    }

    private fun url(host: String, path: String = "") = "http://$host:${server.port}$path"

    @Before
    fun setUp() {
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        rules = mapOf("dsh.example.test" to credential)
    }

    @After
    fun tearDown() = server.shutdown()

    @Test
    fun `an api call to the saved host carries the credential next to the harness session`() = runBlocking {
        server.enqueue(MockResponse().setBody("""{"ok":true}""").setHeader("Content-Type", "application/json"))
        val transport = OkHttpRpcTransport(url("dsh.example.test"), client, authorization = "Bearer launch", cookie = "dsh_session=abc")

        transport.post("/api/session/canOpenWorkspacePath", "{}")

        val recorded = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertEquals("id.access", recorded.getHeader(CloudflareAccess.HEADER_CLIENT_ID))
        assertEquals("s3cret", recorded.getHeader(CloudflareAccess.HEADER_CLIENT_SECRET))
        assertEquals(token, recorded.getHeader(CloudflareAccess.HEADER_TOKEN))
        assertEquals("dsh_session=abc; CF_Authorization=$token", recorded.getHeader("Cookie"))
        assertEquals("Bearer launch", recorded.getHeader("Authorization"))
    }

    @Test
    fun `a host with nothing saved is left alone`() = runBlocking {
        server.enqueue(MockResponse().setBody("{}"))
        OkHttpRpcTransport(url("other.example.test"), client, cookie = "dsh_session=abc").post("/api/x", "{}")

        val recorded = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertNull(recorded.getHeader(CloudflareAccess.HEADER_CLIENT_ID))
        assertNull(recorded.getHeader(CloudflareAccess.HEADER_TOKEN))
        assertEquals("dsh_session=abc", recorded.getHeader("Cookie"))
    }

    @Test
    fun `the mux upgrade carries the credential`() {
        server.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {}))
        val sink = Sink()
        val socket = WsChannel(url("dsh.example.test", "/api/remote.mux"), client, sink, cookie = "dsh_session=abc")
        socket.start()
        try {
            assertEquals("open", sink.events.poll(5, TimeUnit.SECONDS))
        } finally {
            socket.close()
        }
        val recorded = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertEquals("websocket", recorded.getHeader("Upgrade"))
        assertEquals("id.access", recorded.getHeader(CloudflareAccess.HEADER_CLIENT_ID))
        assertEquals("s3cret", recorded.getHeader(CloudflareAccess.HEADER_CLIENT_SECRET))
        assertEquals("dsh_session=abc; CF_Authorization=$token", recorded.getHeader("Cookie"))
    }

    @Test
    fun `an api call Access turns away reads as Access, without fetching its sign-in page`() = runBlocking {
        rules = emptyMap()
        server.enqueue(accessRedirect())
        val transport = OkHttpRpcTransport(url("dsh.example.test"), client)

        val failure = runCatching { transport.post("/api/session/canOpenWorkspacePath", "{}") }
            .exceptionOrNull() as? RpcTransportException
            ?: throw AssertionError("a request Access turned away should fail with its status")
        assertEquals(CLOUDFLARE_ACCESS_STATUS, failure.status)
        assertEquals(TransportFailure.OTHER, TransportFailures.classify(failure))
        assertTrue(failure.message.orEmpty(), failure.message.orEmpty().contains("Cloudflare Access"))
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `a mux upgrade Access turns away reads as Access`() {
        rules = emptyMap()
        server.enqueue(accessRedirect())
        // OkHttp runs no network interceptor for an upgrade, so this one follows the redirect.
        server.enqueue(MockResponse().setBody("<html>Sign in</html>").setHeader("Content-Type", "text/html"))
        val sink = Sink()
        val socket = WsChannel(url("dsh.example.test", "/api/remote.mux"), client, sink)
        socket.start()
        try {
            assertEquals("closed", sink.events.poll(5, TimeUnit.SECONDS))
        } finally {
            socket.close()
        }
        val failure = sink.cause as? RpcTransportException
            ?: throw AssertionError("expected a refusal carrying its status, was ${sink.cause}")
        assertEquals(CLOUDFLARE_ACCESS_STATUS, failure.status)
        assertEquals(TransportFailure.OTHER, TransportFailures.classify(failure))
    }

    @Test
    fun `a redirect off the saved host leaves the credential behind`() {
        server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", url("elsewhere.example.test", "/next")))
        server.enqueue(MockResponse().setBody("ok"))
        val request = Request.Builder().url(url("dsh.example.test", "/start")).header("Cookie", "dsh_session=abc").build()

        client.newCall(request).execute().use { assertEquals(200, it.code) }

        val first = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertEquals("s3cret", first.getHeader(CloudflareAccess.HEADER_CLIENT_SECRET))
        val second = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertEquals("/next", second.path)
        assertNull(second.getHeader(CloudflareAccess.HEADER_CLIENT_ID))
        assertNull(second.getHeader(CloudflareAccess.HEADER_CLIENT_SECRET))
        assertNull(second.getHeader(CloudflareAccess.HEADER_TOKEN))
        assertEquals("dsh_session=abc", second.getHeader("Cookie"))
    }

    @Test
    fun `a redirect to another saved host carries that host's credential`() {
        val other = CloudflareAccessCredential(clientId = "other.access", clientSecret = "other")
        rules = rules + ("*.lab.example.test" to other)
        server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", url("dsh.lab.example.test", "/next")))
        server.enqueue(MockResponse().setBody("ok"))

        client.newCall(Request.Builder().url(url("dsh.example.test", "/start")).build()).execute().close()

        server.takeRequest(5, TimeUnit.SECONDS)!!
        val second = server.takeRequest(5, TimeUnit.SECONDS)!!
        assertEquals("other.access", second.getHeader(CloudflareAccess.HEADER_CLIENT_ID))
        assertEquals("other", second.getHeader(CloudflareAccess.HEADER_CLIENT_SECRET))
        assertNull(second.getHeader(CloudflareAccess.HEADER_TOKEN))
        assertNull(second.getHeader("Cookie"))
    }

    @Test
    fun `a sign-in past its expiry is renewed before the request goes out`() {
        val expired = CloudflareAccessCredential(appToken = jwt(exp = 1_000_000_000), orgToken = "org")
        val fresh = expired.copy(appToken = jwt(exp = 4_000_000_000))
        rules = mapOf("dsh.example.test" to expired)
        renewer = { _, _ ->
            rules = mapOf("dsh.example.test" to fresh)
            fresh
        }
        server.enqueue(MockResponse().setBody("ok"))

        client.newCall(Request.Builder().url(url("dsh.example.test", "/api/x")).build()).execute().use { assertEquals(200, it.code) }

        assertEquals(listOf("dsh.example.test"), renewals)
        assertEquals(fresh.appToken, server.takeRequest(5, TimeUnit.SECONDS)!!.getHeader(CloudflareAccess.HEADER_TOKEN))
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `a sign-in Access turns away is renewed once and the request sent again`() = runBlocking {
        val signedIn = CloudflareAccessCredential(appToken = jwt(exp = 4_000_000_000), orgToken = "org")
        val fresh = signedIn.copy(appToken = jwt(exp = 4_100_000_000))
        rules = mapOf("dsh.example.test" to signedIn)
        renewer = { _, _ ->
            rules = mapOf("dsh.example.test" to fresh)
            fresh
        }
        server.enqueue(accessRedirect())
        server.enqueue(MockResponse().setBody("""{"ok":true}""").setHeader("Content-Type", "application/json"))

        OkHttpRpcTransport(url("dsh.example.test"), client).post("/api/session/canOpenWorkspacePath", "{}")

        assertEquals(listOf("dsh.example.test"), renewals)
        assertEquals(signedIn.appToken, server.takeRequest(5, TimeUnit.SECONDS)!!.getHeader(CloudflareAccess.HEADER_TOKEN))
        assertEquals(fresh.appToken, server.takeRequest(5, TimeUnit.SECONDS)!!.getHeader(CloudflareAccess.HEADER_TOKEN))
    }

    @Test
    fun `a refusal is not retried without an org token, nor when the renewal comes to nothing`() = runBlocking {
        rules = mapOf("dsh.example.test" to CloudflareAccessCredential(appToken = jwt(exp = 4_000_000_000)))
        server.enqueue(accessRedirect())
        assertEquals(CLOUDFLARE_ACCESS_STATUS, statusOf { OkHttpRpcTransport(url("dsh.example.test"), client).post("/api/x", "{}") })
        assertTrue(renewals.isEmpty())

        rules = mapOf("dsh.example.test" to CloudflareAccessCredential(appToken = jwt(exp = 4_000_000_000), orgToken = "org"))
        server.enqueue(accessRedirect())
        assertEquals(CLOUDFLARE_ACCESS_STATUS, statusOf { OkHttpRpcTransport(url("dsh.example.test"), client).post("/api/x", "{}") })
        assertEquals(listOf("dsh.example.test"), renewals)
        assertEquals(2, server.requestCount)
    }

    private suspend fun statusOf(block: suspend () -> Unit): Int? =
        (runCatching { block() }.exceptionOrNull() as? RpcTransportException)?.status

    private fun jwt(exp: Long): String {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        return encoder.encodeToString("""{"alg":"RS256"}""".toByteArray()) + "." +
            encoder.encodeToString("""{"exp":$exp}""".toByteArray()) + ".c2ln"
    }

    /** What Access answers a request it will not let through: a redirect to the team's sign-in page. */
    private fun accessRedirect() = MockResponse()
        .setResponseCode(302)
        .setHeader("Location", url("team.cloudflareaccess.com", "/cdn-cgi/access/login/dsh.example.test?kid=1"))

    private class Sink : WsChannelSink {
        val events = LinkedBlockingQueue<String>()

        @Volatile
        var cause: Throwable? = null

        override fun onOpen() {
            events.add("open")
        }

        override fun onMessage(text: String) = Unit

        override fun onClosed(cause: Throwable?) {
            this.cause = cause
            events.add("closed")
        }
    }
}

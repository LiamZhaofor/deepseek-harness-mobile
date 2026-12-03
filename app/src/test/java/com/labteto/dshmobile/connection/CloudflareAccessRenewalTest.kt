package com.labteto.dshmobile.connection

import okhttp3.Dns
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
import org.junit.Before
import org.junit.Test
import java.net.InetAddress
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList

/**
 * The org-token exchange against a local server standing in for both the application's hostname and
 * the team's Access domain (every name resolves to it). It answers the way Access does: the
 * application sends the request to the team's login page, which, shown the team session, sends it on
 * to the application's authorized step, which sets the new application token.
 *
 * Every answer is bodiless, since the exchange asks with HEAD.
 */
class CloudflareAccessRenewalTest {

    private val server = MockWebServer()
    private val host = "dsh.example.test"
    private val team = "team.cloudflareaccess.com"

    private val orgToken = jwt(exp = FUTURE, sub = "org")
    private val oldAppToken = jwt(exp = PAST, sub = "old")
    private val newAppToken = jwt(exp = FUTURE, sub = "new")

    private data class Seen(val host: String, val method: String, val path: String, val cookie: String?)

    private val seen = CopyOnWriteArrayList<Seen>()

    /** Where the application sends a request with no token: the login page, Access's or another. */
    private var loginPage: (port: Int) -> String = { port -> "http://$team:$port/cdn-cgi/access/login/$host?kid=aud&redirect_url=%2F" }
    private var authorizedCookie = "CF_Authorization=$newAppToken; Path=/; Max-Age=86400; HttpOnly"

    private var saved: CloudflareAccessCredential? = CloudflareAccessCredential(appToken = oldAppToken, orgToken = orgToken)
    private val saves = mutableListOf<String>()
    private var now = System.currentTimeMillis()

    private val renewal by lazy {
        CloudflareAccessRenewal(
            client = OkHttpClient.Builder()
                .dns(object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> = listOf(InetAddress.getByName("127.0.0.1"))
                })
                .build(),
            savedFor = { if (it == host) saved else null },
            save = { _, org, app ->
                val held = saved
                if (held != null && held.orgToken == org) {
                    saved = held.copy(appToken = app)
                    saves += app
                    true
                } else {
                    false
                }
            },
            appUrl = { name -> "http://$name:${server.port}/".toHttpUrl() },
            clock = { now },
        )
    }

    @Before
    fun setUp() {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val name = request.getHeader("Host").orEmpty().substringBefore(':')
                val path = request.path.orEmpty()
                val cookie = request.getHeader("Cookie")
                seen += Seen(name, request.method.orEmpty(), path, cookie)
                return when {
                    name == host && path.startsWith("/cdn-cgi/access/authorized") -> MockResponse()
                        .setResponseCode(302)
                        .setHeader("Location", "/")
                        .addHeader("Set-Cookie", authorizedCookie)
                    name == host -> MockResponse()
                        .setResponseCode(302)
                        .setHeader("Location", loginPage(server.port))
                        .addHeader("Set-Cookie", "CF_AppSession=sess; Path=/; HttpOnly")
                    // The team's login page: straight through for its own session, the sign-in form otherwise.
                    path.startsWith("/cdn-cgi/access/login") && cookie == "CF_Authorization=$orgToken" -> MockResponse()
                        .setResponseCode(302)
                        .setHeader("Location", "http://$host:${server.port}/cdn-cgi/access/authorized?token=t")
                    path.startsWith("/cdn-cgi/access/login") -> MockResponse().setResponseCode(200)
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
    }

    @After
    fun tearDown() = server.shutdown()

    @Test
    fun `an org token is exchanged for a fresh application token without the browser`() {
        val renewed = renewal.renew(host, saved!!)

        assertEquals(newAppToken, renewed?.appToken)
        assertEquals(orgToken, renewed?.orgToken)
        assertEquals(listOf(newAppToken), saves)
        assertEquals(
            listOf("$host /", "$team /cdn-cgi/access/login/$host?kid=aud&redirect_url=%2F", "$host /cdn-cgi/access/authorized?token=t"),
            seen.map { "${it.host} ${it.path}" },
        )
        assertTrue(seen.all { it.method == "HEAD" })
        // The org token goes to the login page alone, and the application's session cookie back to its own step.
        assertEquals(listOf(null, "CF_Authorization=$orgToken", "CF_AppSession=sess"), seen.map { it.cookie })
    }

    @Test
    fun `an org token Access no longer takes renews nothing and is not tried again at once`() {
        saved = saved!!.copy(orgToken = jwt(exp = FUTURE, sub = "revoked"))

        assertNull(renewal.renew(host, saved!!))
        val tried = seen.size
        assertTrue(tried > 0)

        assertNull(renewal.renew(host, saved!!))
        assertEquals(tried, seen.size)

        now += CloudflareAccessRenewal.RETRY_AFTER_FAILURE_MS + 1
        assertNull(renewal.renew(host, saved!!))
        assertTrue(seen.size > tried)
        assertTrue(saves.isEmpty())
    }

    @Test
    fun `an expired org token is not even tried`() {
        saved = saved!!.copy(orgToken = jwt(exp = PAST, sub = "org"))

        assertNull(renewal.renew(host, saved!!))
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `a token renewed while this request waited is taken as it is`() {
        val stale = saved!!
        saved = stale.copy(appToken = newAppToken)

        assertEquals(newAppToken, renewal.renew(host, stale)?.appToken)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `a sign-in removed meanwhile is not brought back`() {
        val stale = saved!!
        saved = null

        assertNull(renewal.renew(host, stale))
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `the org token is not sent to a login page that is not Access's`() {
        loginPage = { port -> "http://elsewhere.example.test:$port/cdn-cgi/access/login/$host?kid=aud" }

        assertNull(renewal.renew(host, saved!!))
        assertNull(seen.single { it.host == "elsewhere.example.test" }.cookie)
        assertTrue(saves.isEmpty())
    }

    @Test
    fun `an application token Access sets already expired is not taken`() {
        authorizedCookie = "CF_Authorization=$newAppToken; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT"

        assertNull(renewal.renew(host, saved!!))
        assertTrue(saves.isEmpty())
    }

    private fun jwt(exp: Long, sub: String): String {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        return encoder.encodeToString("""{"alg":"RS256"}""".toByteArray()) + "." +
            encoder.encodeToString("""{"sub":"$sub","exp":$exp}""".toByteArray()) + ".c2ln"
    }

    private companion object {
        const val FUTURE = 4_000_000_000L
        const val PAST = 1_000_000_000L
    }
}

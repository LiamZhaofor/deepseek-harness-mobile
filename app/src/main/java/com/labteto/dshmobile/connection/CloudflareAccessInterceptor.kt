package com.labteto.dshmobile.connection

import com.labteto.dshmobile.core.wire.CLOUDFLARE_ACCESS_STATUS
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response

/**
 * Puts the Cloudflare Access credential for a request's hostname on that request, and turns Access's
 * sign-in page into a failure the app can name.
 *
 * Installed on the one shared `OkHttpClient`, so it covers every path to a harness without each of
 * them being taught about Access: the `/api` calls, downloads and uploads, the `/api/remote.mux`
 * WebSocket upgrade (the one request that socket ever sends, so the one that must carry it), the
 * launch-token exchange, and the probes behind the connect screen. Every client the app derives from
 * the shared one — the pinned relay clients, the per-transport timeouts — keeps its interceptors.
 *
 * An application interceptor, because OkHttp runs no network interceptor for a WebSocket upgrade. It
 * sees the request once, before redirects, and the final response after them; the challenge check
 * walks the redirect chain itself (see [CloudflareAccess.isChallenge]). [CloudflareAccessRedirectGuard]
 * is the other half, on every hop of an ordinary call.
 *
 * Hosts with no saved credential pass through untouched apart from that check, which is what tells
 * a user who has not set anything up yet why a correct address will not connect.
 *
 * A browser sign-in is kept going here too, with [renew] ([CloudflareAccessRenewal]): an application
 * token that has run out is renewed before the request goes out, and one Access turns away anyway
 * (revoked, or the phone's clock is off) gets one renewal and one retry. Here rather than in the
 * connection loop, so the probes, downloads and the mux upgrade are all covered.
 */
class CloudflareAccessInterceptor(
    private val credentialFor: (host: String) -> CloudflareAccessCredential?,
    private val renew: ((host: String, stale: CloudflareAccessCredential) -> CloudflareAccessCredential?)? = null,
    private val clock: () -> Long = System::currentTimeMillis,
) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val host = original.url.host
        val saved = credentialFor(host)
        val renew = renew ?: return send(chain, original, saved)
        val ahead = if (saved != null && saved.needsRenewal(clock())) renew(host, saved) else null
        val credential = ahead ?: saved
        val response = send(chain, original, credential)
        if (response.code != CLOUDFLARE_ACCESS_STATUS || ahead != null || credential == null || !credential.hasOrgToken) {
            return response
        }
        // A body that can be sent only once cannot be sent again.
        if (original.body?.isOneShot() == true) return response
        val fresh = renew(host, credential) ?: return response
        response.close()
        return send(chain, original, fresh)
    }

    private fun send(chain: Interceptor.Chain, original: Request, credential: CloudflareAccessCredential?): Response {
        val request = if (credential != null) CloudflareAccess.authorize(original, credential) else original
        return CloudflareAccess.replaceChallenge(original, chain.proceed(request))
    }
}

/**
 * The network half of [CloudflareAccessInterceptor]: on each hop, the request carries the credential
 * saved for that hop's own host and no other.
 *
 * OkHttp copies an application request's headers onto every redirect it follows and drops only
 * `Authorization` when the host changes, so without this a redirect off the harness would hand the
 * service token to wherever it pointed. It also answers a redirect to Access's sign-in page with the
 * challenge status at once, so the app neither fetches that page nor fails on the way to it.
 *
 * OkHttp skips network interceptors for WebSocket upgrades; the mux socket is only ever opened
 * against the harness's own address, where [CloudflareAccessInterceptor] has already done the work.
 */
class CloudflareAccessRedirectGuard(
    private val credentialFor: (host: String) -> CloudflareAccessCredential?,
) : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val hop = chain.request()
        val bare = CloudflareAccess.strip(hop)
        val credential = credentialFor(hop.url.host)
        val request = if (credential != null) CloudflareAccess.authorize(bare, credential) else bare
        return CloudflareAccess.replaceChallenge(hop, chain.proceed(request))
    }
}

package com.labteto.dshmobile.connection

import android.os.Handler
import android.os.Looper
import android.webkit.CookieManager

/**
 * Gives the in-app web views the same Access sign-in as the app's own requests. They keep a cookie
 * jar of their own, and Access reads `CF_Authorization` from it.
 *
 * Best effort, and on the main thread, whoever calls: a renewal arrives on an OkHttp thread, and the
 * first `CookieManager` call of a process loads the WebView. Without a WebView nothing else is lost.
 */
object CloudflareAccessWebViews {
    fun share(host: String, appToken: String) {
        runCatching {
            Handler(Looper.getMainLooper()).post {
                runCatching {
                    val cookies = CookieManager.getInstance()
                    cookies.setCookie("https://$host/", "${CloudflareAccess.COOKIE_NAME}=$appToken; Path=/; Secure; HttpOnly")
                    cookies.flush()
                }
            }
        }
    }
}

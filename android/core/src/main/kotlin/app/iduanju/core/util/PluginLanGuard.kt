package app.iduanju.core.util

import okhttp3.Dns
import okhttp3.Interceptor
import okhttp3.Response
import java.net.InetAddress
import java.net.UnknownHostException

/**
 * Y12: core-side counterpart of the player path's `PlayerLanGuard`
 * (`android/app/.../ui/player/PlayerMedia.kt:61-69`). `PluginHost` lives in core and cannot
 * reference app-module classes, so the filtering logic is reproduced here against [NetGuard]
 * instead of being imported from the player.
 *
 * Closes the DNS-rebinding TOCTOU window in plugin `http.request`: `PluginHost.check()` only
 * pre-checks the hostname before connecting, but the pre-check and the actual connect are two
 * independent resolutions — a hostile DNS can answer a public IP at check time and a private IP
 * at connect time. Filtering at the [Dns] layer makes the resolution OkHttp actually connects
 * with the filtered one, so the pre-check and the connect can no longer disagree. The
 * [Interceptor] half covers what DNS filtering cannot: OkHttp never calls [Dns] for IP-literal
 * hosts, so a literal private address in the URL (or reached via a redirect that slipped past
 * `check()`) is refused here instead.
 *
 * Behaviour notes:
 * - A lookup that resolves to nothing allowed throws [UnknownHostException] (fail-closed, same
 *   as the P6 `resolvesToBlocked` fix: DNS failure / empty result must not mean "allow").
 * - `198.18.0.0/15` (Clash/sing-box Fake-IP) is deliberately NOT blocked here, matching
 *   [NetGuard.isBlockedAddress]: it is a proxy-internal mapping address, not a reachable LAN
 *   address, and blocking it would break proxy users.
 * - `NetGuard.resolverOverride` (unit-test hook) is intentionally not consulted: it only fakes
 *   the pre-check in `resolvesToBlocked`, while this guard filters the real resolution.
 */
object PluginLanGuard : Interceptor, Dns {
    private class LanRefused(host: String) : UnknownHostException("不允许访问内网地址（$host）")

    private fun allowed(a: InetAddress) = !NetGuard.isBlockedAddress(a)

    override fun lookup(hostname: String): List<InetAddress> =
        Dns.SYSTEM.lookup(hostname).filter { allowed(it) }.ifEmpty { throw LanRefused(hostname) }

    override fun intercept(chain: Interceptor.Chain): Response {
        val h = chain.request().url.host
        if (h == "localhost" || h.startsWith("127.") || h == "::1") throw LanRefused(h)
        if (NetGuard.isIPLiteral(h) && !allowed(InetAddress.getByName(h))) throw LanRefused(h)
        return chain.proceed(chain.request())
    }
}

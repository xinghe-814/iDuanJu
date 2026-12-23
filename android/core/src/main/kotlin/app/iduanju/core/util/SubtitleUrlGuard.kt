package app.iduanju.core.util

import java.net.URI

/**
 * P4: subtitle URLs get the same SSRF guard as plugin stream URLs.
 *
 * Before this fix, `PlayerMedia.subtitle()` only rejected a blank URL and then fed
 * `Uri.parse(s.url)` straight into a `SubtitleConfiguration`, so any scheme or
 * private-network address (`http://192.168.x.x/…`, `http://169.254.169.254/…`,
 * `file:///…`) would be fetched once subtitles are wired up. This guard reuses the
 * exact parse-time check `PluginVideo.resolve()` applies to stream URLs, so a
 * subtitle URL is only accepted when it is:
 *
 *  - `https` only (no `http`, `file`, or any other scheme; scheme compared
 *    case-insensitively, unlike the stream check which compares the raw scheme);
 *  - port 443 or absent (no explicit non-443 port);
 *  - without userinfo (`https://user:pass@host/…` is rejected);
 *  - not an IP literal that [NetGuard.isBlockedIP] blocks (loopback, private,
 *    link-local, CGNAT, …), and not a hostname that
 *    [NetGuard.resolvesToBlocked] blocks (resolves to a private address).
 *
 * Known inherited limits (owned elsewhere, not fixed here): the IPv4-mapped IPv6
 * bypass (P3) and the fail-open on DNS lookup failure (P6) both live inside
 * `NetGuard` and affect streams the same way; fixing `NetGuard` fixes this guard
 * too, because it delegates to it. Redirect-time safety (P2) is a transport
 * concern: subtitle fetches go through the same `PlayerHttp.client(lan)` path as
 * streams, so whatever the P2 fix does for streams applies to subtitles as well.
 *
 * Returns the trimmed original URL when it passes, `null` when it must be
 * dropped. Callers drop the track and log the rejection (same handling as an
 * invalid stream address); they must not fail the whole playback.
 */
object SubtitleUrlGuard {
    private const val MAX_URL_LENGTH = 2000

    /** The cleaned URL when it passes the SSRF guard, `null` when the track must be dropped. */
    fun clean(raw: String?): String? {
        val u = raw?.trim().orEmpty()
        if (u.isEmpty() || u.length > MAX_URL_LENGTH) return null
        if (u.any { it.code < 0x20 || it.code == 0x7f }) return null
        val uri = runCatching { URI(u) }.getOrNull() ?: return null
        val host = uri.host ?: return null
        if (uri.scheme?.lowercase() != "https") return null
        if (uri.rawUserInfo != null) return null
        val port = uri.port
        if (port != -1 && port != 443) return null
        if (NetGuard.isIPLiteral(host)) {
            if (NetGuard.isBlockedIP(host.trim('[', ']'))) return null
        } else if (NetGuard.resolvesToBlocked(host)) return null
        return u
    }

    fun isAllowed(raw: String?): Boolean = clean(raw) != null
}

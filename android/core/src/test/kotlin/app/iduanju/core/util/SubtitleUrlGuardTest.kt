package app.iduanju.core.util

import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/**
 * P4: subtitle URLs must pass the same SSRF guard as plugin stream URLs.
 * DNS is stubbed through [NetGuard.resolverOverride] (same pattern as
 * LegadoMediaPortTest / PluginVideoResolveLanTest); every hostname used here is
 * distinct so the 5-minute "not blocked" cache in NetGuard cannot leak one case
 * into another.
 */
class SubtitleUrlGuardTest {

    private fun defaultResolver(): (String) -> List<String> = { host ->
        when (host) {
            "private.example.com" -> listOf("10.0.0.5")
            "metadata.example.com" -> listOf("169.254.169.254")
            "loopback.example.com" -> listOf("127.0.0.1")
            "mixed.example.com" -> listOf("93.184.216.34", "192.168.1.1")
            else -> listOf("93.184.216.34")
        }
    }

    @Before fun setup() {
        NetGuard.resolverOverride = defaultResolver()
    }

    @After fun cleanup() { NetGuard.resolverOverride = null }

    // --- must be rejected ---

    @Test fun httpPrivateIpRejected() {
        assertNull(SubtitleUrlGuard.clean("http://192.168.1.1/sub.vtt"))
        assertFalse(SubtitleUrlGuard.isAllowed("http://192.168.1.1/sub.vtt"))
    }

    @Test fun httpMetadataIpRejected() {
        assertNull(SubtitleUrlGuard.clean("http://169.254.169.254/x.vtt"))
    }

    @Test fun httpPublicHostRejected() {
        // Scheme must be https even for a public host.
        assertNull(SubtitleUrlGuard.clean("http://cdn.example.com/sub.vtt"))
    }

    @Test fun fileSchemeRejected() {
        assertNull(SubtitleUrlGuard.clean("file:///sdcard/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("file:///etc/passwd"))
    }

    @Test fun userinfoRejected() {
        assertNull(SubtitleUrlGuard.clean("https://user:pass@cdn.example.com/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://user@cdn.example.com/sub.vtt"))
    }

    @Test fun non443PortRejected() {
        assertNull(SubtitleUrlGuard.clean("https://cdn.example.com:8443/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://cdn.example.com:80/sub.vtt"))
    }

    @Test fun relativeUrlRejected() {
        assertNull(SubtitleUrlGuard.clean("/subs/a.vtt"))
        assertNull(SubtitleUrlGuard.clean("subs/a.vtt"))
        assertNull(SubtitleUrlGuard.clean("//cdn.example.com/sub.vtt"))
    }

    @Test fun blankUrlRejected() {
        assertNull(SubtitleUrlGuard.clean(""))
        assertNull(SubtitleUrlGuard.clean("   "))
        assertNull(SubtitleUrlGuard.clean(null))
    }

    @Test fun httpsPrivateIpLiteralRejected() {
        assertNull(SubtitleUrlGuard.clean("https://192.168.1.1/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://10.0.0.5/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://127.0.0.1/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://169.254.169.254/x.vtt"))
    }

    @Test fun hostnameResolvingToPrivateIpRejected() {
        assertNull(SubtitleUrlGuard.clean("https://private.example.com/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://metadata.example.com/x.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://loopback.example.com/x.vtt"))
    }

    @Test fun hostnameWithOnePrivateAddressRejected() {
        assertNull(SubtitleUrlGuard.clean("https://mixed.example.com/sub.vtt"))
    }

    @Test fun ipv4MappedIpv6LiteralRejected() {
        // P3: ::ffff:10.0.0.1 is 10.0.0.1 in another spelling; NetGuard unwraps it.
        assertNull(SubtitleUrlGuard.clean("https://[::ffff:10.0.0.1]/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://[::ffff:127.0.0.1]/sub.vtt"))
        assertNull(SubtitleUrlGuard.clean("https://[::ffff:169.254.169.254]/x.vtt"))
    }

    @Test fun dnsFailureRejected() {
        // P6: a DNS lookup failure is fail-closed — unresolvable does not mean safe.
        NetGuard.resolverOverride = { throw RuntimeException("dns down") }
        try {
            assertNull(SubtitleUrlGuard.clean("https://unresolvable.example.com/sub.vtt"))
        } finally {
            NetGuard.resolverOverride = defaultResolver()
        }
    }

    // --- must be allowed ---

    @Test fun publicHttps443Allowed() {
        assertEquals(
            "https://cdn.example.com:443/sub.vtt",
            SubtitleUrlGuard.clean("https://cdn.example.com:443/sub.vtt"),
        )
    }

    @Test fun publicHttpsImplicitPortAllowed() {
        assertEquals(
            "https://cdn.example.com/sub.vtt",
            SubtitleUrlGuard.clean("https://cdn.example.com/sub.vtt"),
        )
        assertTrue(SubtitleUrlGuard.isAllowed("https://cdn.example.com/sub.vtt"))
    }

    @Test fun publicHttpsWithQueryAllowed() {
        // Signed subtitle URLs carry a token in the query, same as stream URLs.
        assertEquals(
            "https://cdn.example.com/sub.vtt?token=abc&exp=123",
            SubtitleUrlGuard.clean("https://cdn.example.com/sub.vtt?token=abc&exp=123"),
        )
    }

    @Test fun publicIpLiteralAllowed() {
        // Same as the stream check: a public IP literal with a valid TLS cert is allowed.
        assertEquals(
            "https://93.184.216.34/sub.vtt",
            SubtitleUrlGuard.clean("https://93.184.216.34/sub.vtt"),
        )
    }

    @Test fun ipv4MappedPublicIpv6Allowed() {
        // ::ffff:8.8.8.8 embeds a public IPv4, so it is allowed like a plain public literal.
        assertEquals(
            "https://[::ffff:8.8.8.8]/sub.vtt",
            SubtitleUrlGuard.clean("https://[::ffff:8.8.8.8]/sub.vtt"),
        )
    }

    @Test fun surroundingWhitespaceTrimmed() {
        assertEquals(
            "https://cdn.example.com/sub.vtt",
            SubtitleUrlGuard.clean("  https://cdn.example.com/sub.vtt\n"),
        )
    }
}

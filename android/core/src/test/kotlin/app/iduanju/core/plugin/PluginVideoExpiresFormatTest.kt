package app.iduanju.core.plugin

import app.iduanju.core.hongguo.HGEpisode
import app.iduanju.core.hongguo.HGStreamKind
import app.iduanju.core.util.NetGuard
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.nio.file.Files

/**
 * F4 + F7 (playback group):
 *
 * F4 — plugin `expiresAt` has no agreed unit (seconds or milliseconds) and was copied verbatim
 * into [app.iduanju.core.hongguo.HGResolvedVideo.expiresAt] with no reader. The parse-time
 * contract is now: normalize to epoch milliseconds (values < 1e12 are seconds, ×1000; >= 1e12
 * are already milliseconds; 0 / missing stays 0 = never expires), so the EpisodeCache reader
 * can compare against `System.currentTimeMillis()`.
 *
 * F7 — plugin `format` was compared case-sensitively (`fmt == "hls"` missed `"HLS"`), and
 * `.m3u8` was judged by a whole-URL substring (`u.contains(".m3u8")`), so a query like
 * `?x=.m3u8` made a plain MP4 stream HLS. `format` is now lowercased before comparison (same
 * as `parseBlocks()` in the same file) and `.m3u8` is judged on the last path segment's
 * extension only.
 */
class PluginVideoExpiresFormatTest {

    private val manifestJSON = """{"schema":1,"id":"com.example.test.video","name":"Test","version":"1.0.0","author":{"name":"t"},
        "type":"video","adult":false,"minAppVersion":"1.0","entry":"main.js","permissions":{"http":["cdn.example.com"]},
        "capabilities":["home","detail","play"]}"""

    /** Fake engine: `__idjCall("play", …)` answers with the canned play() JSON, nothing else runs JS. */
    private class ScriptedEngine(private val playJson: String) : PluginEngine {
        override fun install(hostRaw: (String, String) -> String?) {}
        override fun eval(src: String, name: String): Any? = when {
            src.startsWith("__idjCall(") -> null
            src == "globalThis.__idjState" -> "ok"
            src == "globalThis.__idjResult" -> playJson
            else -> null
        }
        override fun close() {}
    }

    private fun video(playJson: String): PluginVideo {
        val bundle = PluginBundle.parse(
            JSONObject().put("manifest", JSONObject(manifestJSON))
                .put("files", JSONObject().put("main.js", "export default { play() {} }")).toString()
        )
        val dir = Files.createTempDirectory("plg-expires-format").toFile()
        val inst = PluginInstance(bundle, PluginHost(bundle.manifest, dir), { ScriptedEngine(playJson) })
        return PluginVideo(inst)
    }

    private fun ep() = HGEpisode(1, PluginVideo.epVid("com.example.test.video", "s1", "e1"))

    @Before fun setup() {
        // The test host is not real: pretend it resolves to a public address so resolve()'s DNS
        // guard passes it (same pattern as PluginVideoResolveLanTest).
        NetGuard.resolverOverride = { listOf("93.184.216.34") }
    }

    @After fun cleanup() { NetGuard.resolverOverride = null }

    // ── F4: expiresAt normalization ──────────────────────────────────────────────────────────

    @Test fun expiresAtSecondsNormalizedToMillis() {
        val v = video("""{"streams":[{"url":"https://cdn.example.com/v.mp4"}],
            "expiresAt":1790000000}""")
        assertEquals(1790000000L * 1000, v.resolve(ep()).expiresAt)
    }

    @Test fun expiresAtMillisKeptAsIs() {
        val v = video("""{"streams":[{"url":"https://cdn.example.com/v.mp4"}],
            "expiresAt":1790000000000}""")
        assertEquals(1790000000000L, v.resolve(ep()).expiresAt)
    }

    @Test fun expiresAtMissingStaysZero() {
        val v = video("""{"streams":[{"url":"https://cdn.example.com/v.mp4"}]}""")
        assertEquals(0L, v.resolve(ep()).expiresAt)
    }

    @Test fun normalizeExpiresAtBoundary() {
        assertEquals(0L, PluginVideo.normalizeExpiresAt(0))
        assertEquals(0L, PluginVideo.normalizeExpiresAt(-5))
        assertEquals(999_999_999_999L * 1000, PluginVideo.normalizeExpiresAt(999_999_999_999L))
        assertEquals(1_000_000_000_000L, PluginVideo.normalizeExpiresAt(1_000_000_000_000L))
    }

    // ── F7: format case-insensitive + .m3u8 by path extension ─────────────────────────────────

    @Test fun uppercaseFormatHlsIsRecognized() {
        val v = video("""{"streams":[
            {"url":"https://cdn.example.com/v.mp4","format":"HLS"},
            {"url":"https://cdn.example.com/v2.mp4","format":"Mp4"}]}""")
        val r = v.resolve(ep())
        assertEquals(2, r.streams.size)
        assertEquals("uppercase HLS must be treated as HLS", HGStreamKind.hls, r.streams[0].kind)
        assertEquals("mixed-case Mp4 must be treated as MP4", HGStreamKind.mp4Clear, r.streams[1].kind)
    }

    @Test fun m3u8InQueryDoesNotMakeHls() {
        val v = video("""{"streams":[
            {"url":"https://cdn.example.com/video.mp4?x=.m3u8"}]}""")
        assertEquals(HGStreamKind.mp4Clear, v.resolve(ep()).streams.single().kind)
    }

    @Test fun m3u8InPathSegmentOrFragmentDoesNotMakeHls() {
        val v = video("""{"streams":[
            {"url":"https://cdn.example.com/m3u8-files/video.mp4"},
            {"url":"https://cdn.example.com/video.mp4#.m3u8"}]}""")
        val r = v.resolve(ep())
        assertEquals(2, r.streams.size)
        assertTrue(r.streams.all { it.kind == HGStreamKind.mp4Clear })
    }

    @Test fun realM3u8ExtensionStillDetectedWithQuery() {
        val v = video("""{"streams":[
            {"url":"https://cdn.example.com/v.m3u8?token=abc"}]}""")
        assertEquals(HGStreamKind.hls, v.resolve(ep()).streams.single().kind)
    }

    @Test fun isM3u8UrlUnit() {
        assertTrue(PluginVideo.isM3u8Url("https://cdn.example.com/v.m3u8"))
        assertTrue(PluginVideo.isM3u8Url("https://cdn.example.com/v.M3U8"))
        assertTrue(PluginVideo.isM3u8Url("https://cdn.example.com/v.m3u8?token=1#frag"))
        assertFalse(PluginVideo.isM3u8Url("https://cdn.example.com/video.mp4?x=.m3u8"))
        assertFalse(PluginVideo.isM3u8Url("https://cdn.example.com/m3u8/video.mp4"))
        assertFalse(PluginVideo.isM3u8Url("https://cdn.example.com/video.mp4"))
        assertFalse(PluginVideo.isM3u8Url("https://cdn.example.com/noext"))
    }
}

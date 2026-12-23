package app.iduanju.core.plugin

import app.iduanju.core.hongguo.HGEpisode
import app.iduanju.core.util.NetGuard
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.nio.file.Files

/**
 * P5: a plugin `play()` danmaku address must pass the same public-HTTPS-443 SSRF guards as
 * stream URLs (PluginVideo.resolve). Before the fix, `danmaku = PluginOut.url(...)` only
 * required an http(s) prefix, so an intranet / non-443 / userinfo address sailed through to
 * ExternalDanmaku.fetch on the unguarded client.
 *
 * A rejected danmaku address must not kill the stream: the stream still resolves, only the
 * danmaku field comes back null.
 */
class PluginVideoDanmakuGuardTest {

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
        val dir = Files.createTempDirectory("plg-danmaku-guard").toFile()
        val inst = PluginInstance(bundle, PluginHost(bundle.manifest, dir), { ScriptedEngine(playJson) })
        return PluginVideo(inst)
    }

    private fun ep() = HGEpisode(1, PluginVideo.epVid("com.example.test.video", "s1", "e1"))

    private fun playJsonWithDanmaku(danmaku: String) =
        """{"streams":[{"url":"https://cdn.example.com/v.m3u8","name":"高清"}],"danmaku":"$danmaku"}"""

    @Before fun setup() {
        // The test host is not real: pretend it resolves to a public address so resolve()'s DNS
        // guard passes it (same pattern as PluginVideoResolveLanTest).
        NetGuard.resolverOverride = { listOf("93.184.216.34") }
    }

    @After fun cleanup() { NetGuard.resolverOverride = null }

    private fun assertDanmakuRejected(danmaku: String) {
        val r = video(playJsonWithDanmaku(danmaku)).resolve(ep())
        assertEquals("the stream itself must still resolve", 1, r.streams.size)
        assertNull("danmaku address must be rejected: $danmaku", r.danmaku)
    }

    @Test fun rejectsPrivateIpDanmaku() {
        assertDanmakuRejected("http://192.168.1.1/dm.xml")
    }

    @Test fun rejectsPrivateIpLiteralHttpsDanmaku() {
        assertDanmakuRejected("https://10.0.0.5/dm.xml")
    }

    @Test fun rejectsLoopbackDanmaku() {
        assertDanmakuRejected("https://127.0.0.1/dm.xml")
    }

    @Test fun rejectsNon443Danmaku() {
        assertDanmakuRejected("https://cdn.example.com:8443/dm.xml")
    }

    @Test fun rejectsUserinfoDanmaku() {
        assertDanmakuRejected("https://user:pass@cdn.example.com/dm.xml")
    }

    @Test fun rejectsPlainHttpDanmaku() {
        assertDanmakuRejected("http://cdn.example.com/dm.xml")
    }

    @Test fun rejectsDnsPrivateDanmaku() {
        // Stream host stays public; only the danmaku host resolves to a private address.
        NetGuard.resolverOverride = { h -> if (h == "dm.example.com") listOf("192.168.1.1") else listOf("93.184.216.34") }
        val r = video(playJsonWithDanmaku("https://dm.example.com/dm.xml")).resolve(ep())
        assertEquals("the stream itself must still resolve", 1, r.streams.size)
        assertNull("danmaku host resolving to a private IP must be rejected", r.danmaku)
    }

    @Test fun acceptsPublicHttpsDanmaku() {
        val r = video(playJsonWithDanmaku("https://cdn.example.com/dm.xml")).resolve(ep())
        assertEquals(1, r.streams.size)
        assertEquals("https://cdn.example.com/dm.xml", r.danmaku)
    }

    @Test fun missingDanmakuStaysNull() {
        val r = video("""{"streams":[{"url":"https://cdn.example.com/v.m3u8","name":"高清"}]}""").resolve(ep())
        assertEquals(1, r.streams.size)
        assertNull(r.danmaku)
    }
}

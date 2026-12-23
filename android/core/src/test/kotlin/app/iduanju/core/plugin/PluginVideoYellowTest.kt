package app.iduanju.core.plugin

import app.iduanju.core.hongguo.HGEpisode
import app.iduanju.core.hongguo.HGStreamKind
import app.iduanju.core.util.NetGuard
import app.iduanju.core.util.ProviderException
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.nio.file.Files
import java.util.Base64

/**
 * Y2 / Y3 / Y7 / Y8 / Y13 — the five yellow (boundary/UX) plugin-parse bugs in PluginVideo.kt.
 *
 * Y2: an inline hlsManifest over the old 2 MB cap was silently dropped and resolve() fell back
 * to fetching the playlist by URL with no trace. The cap is now 8 MB (aligned with the
 * PluginInstance.call() result envelope) and every unusable manifest is logged.
 * Y3: hls.keys with more than one key silently used an arbitrary first entry; rotation is
 * single-key-only by design (see the comment at the keys branch) and is now logged.
 * Y7: when every returned stream failed validation, resolve() claimed the plugin returned
 * nothing; the two cases now have different messages.
 * Y8: streams past the 12-item cap were silently dropped; the overflow is now logged.
 * Y13: detail() capped lines (20) and episodes per line (3000) but not the total across lines
 * (up to 60,000 HGEpisode objects); the total is now capped at 5000 with a log line.
 */
class PluginVideoYellowTest {

    private val manifestJSON = """{"schema":1,"id":"com.example.test.video","name":"Test","version":"1.0.0","author":{"name":"t"},
        "type":"video","adult":false,"minAppVersion":"1.0","entry":"main.js","permissions":{"http":["cdn.example.com"]},
        "capabilities":["home","detail","play"]}"""

    /** Fake engine: `__idjCall("play"/"detail", …)` answers with the canned result JSON. */
    private class ScriptedEngine(private val resultJson: String) : PluginEngine {
        override fun install(hostRaw: (String, String) -> String?) {}
        override fun eval(src: String, name: String): Any? = when {
            src.startsWith("__idjCall(") -> null
            src == "globalThis.__idjState" -> "ok"
            src == "globalThis.__idjResult" -> resultJson
            else -> null
        }
        override fun close() {}
    }

    private val logs = mutableListOf<String>()

    private fun video(resultJson: String): PluginVideo {
        val bundle = PluginBundle.parse(
            JSONObject().put("manifest", JSONObject(manifestJSON))
                .put("files", JSONObject().put("main.js", "export default { play() {} }")).toString()
        )
        val dir = Files.createTempDirectory("plg-yellow").toFile()
        val inst = PluginInstance(bundle, PluginHost(bundle.manifest, dir, log = { logs += it }), { ScriptedEngine(resultJson) })
        return PluginVideo(inst)
    }

    private fun ep() = HGEpisode(1, PluginVideo.epVid("com.example.test.video", "s1", "e1"))

    @Before fun setup() {
        logs.clear()
        // The test host is not real: pretend it resolves to a public address so resolve()'s DNS
        // guard passes it (same pattern as PluginVideoResolveLanTest).
        NetGuard.resolverOverride = { listOf("93.184.216.34") }
    }

    @After fun cleanup() { NetGuard.resolverOverride = null }

    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    // ── Y2: inline hlsManifest ──────────────────────────────────────────────────────────

    private fun playJsonWithManifest(manifest: String): String {
        val stream = JSONObject().put("url", "https://cdn.example.com/v.m3u8").put("name", "高清")
            .put("hlsManifest", manifest)
        return JSONObject().put("streams", JSONArray().put(stream)).toString()
    }

    private fun manifestOfSize(targetChars: Int): String = buildString {
        append("#EXTM3U\n")
        while (length < targetChars) append("#EXTINF:10.0,\nseg.ts\n")
    }

    @Test fun inlineManifestBetween2And8MbAccepted() {
        val r = video(playJsonWithManifest(manifestOfSize(3 * 1024 * 1024))).resolve(ep())
        val s = r.streams.single()
        assertNotNull("a 3 MB inline manifest is inside the 8 MB cap and must be kept", s.hlsManifest)
        assertEquals(HGStreamKind.hls, s.kind)
        assertTrue("no oversize/invalid log for an accepted manifest", logs.none { it.contains("过大") || it.contains("无效") })
    }

    @Test fun inlineManifestWithoutExtm3uLoggedAndIgnored() {
        val r = video(playJsonWithManifest("this is not a playlist")).resolve(ep())
        assertNull("a manifest without #EXTM3U must not be used", r.streams.single().hlsManifest)
        assertTrue("the invalid manifest must be logged, not silently dropped",
            logs.any { it.contains("内联清单无效") })
    }

    @Test fun inlineManifestOverCapLogged() {
        // The over-cap branch is unreachable through resolve() end-to-end: PluginInstance.call()
        // throws E_MEMORY on any result JSON over 8 MB first. Probe the helper directly.
        val v = video("""{"streams":[]}""")
        val big = "#EXTM3U\n" + "x".repeat(8 * 1024 * 1024)
        assertNull(v.inlineManifestOf(big, "hlsManifest"))
        assertTrue(logs.any { it.contains("内联清单过大") && it.contains("回退到按 URL 拉取") })
        assertEquals("an empty manifest is just absent, not an error", null, v.inlineManifestOf("", "hlsManifest"))
        assertTrue("an empty manifest must not log", logs.none { it.contains("hlsManifest") && it.contains("无效") })
    }

    // ── Y3: hls.keys with more than one key ─────────────────────────────────────────────

    @Test fun multiKeyLogsAndKeepsDeterministicFirst() {
        // k2 inserted first: the kept key must be k1 (sorted-first), not insertion-first.
        val keys = JSONObject()
            .put("k2", b64(ByteArray(16) { (it + 16).toByte() }))
            .put("k1", b64(ByteArray(16) { it.toByte() }))
        val stream = JSONObject().put("url", "https://cdn.example.com/bad.m3u8").put("name", "加密")
            .put("hls", JSONObject().put("keys", keys))
        val r = video(JSONObject().put("streams", JSONArray().put(stream)).toString()).resolve(ep())
        val s = r.streams.single()
        assertEquals("the sorted-first key (k1) must be the one kept",
            "000102030405060708090a0b0c0d0e0f", s.key)
        assertTrue("multi-key must be logged, not silently truncated",
            logs.any { it.contains("多 key") && it.contains("2 个") && it.contains("只支持单 key") })
    }

    @Test fun singleKeyDoesNotLogMultiKey() {
        val keys = JSONObject().put("k1", b64(ByteArray(16) { it.toByte() }))
        val stream = JSONObject().put("url", "https://cdn.example.com/bad.m3u8").put("name", "加密")
            .put("hls", JSONObject().put("keys", keys))
        video(JSONObject().put("streams", JSONArray().put(stream)).toString()).resolve(ep())
        assertTrue(logs.none { it.contains("多 key") })
    }

    // ── Y7: all streams dropped by validation ───────────────────────────────────────────

    @Test fun allStreamsBlockedReportsValidationNotEmpty() {
        val v = video("""{"streams":[
            {"url":"https://192.168.1.1/a.m3u8","name":"内网1"},
            {"url":"https://10.0.0.5/b.m3u8","name":"内网2"}]}""")
        try {
            v.resolve(ep())
            fail("all streams dropped, resolve must throw")
        } catch (e: ProviderException) {
            assertTrue("the error must say the addresses failed validation, not that none were returned",
                e.message!!.contains("插件返回的地址未通过安全校验（已丢弃 2 条）"))
            assertFalse(e.message!!.contains("插件没有返回"))
        }
        assertTrue(logs.any { it.contains("全部未通过安全校验") })
    }

    @Test fun noStreamsReturnedKeepsOriginalMessage() {
        val v = video("""{"streams":[]}""")
        try {
            v.resolve(ep())
            fail("no streams, resolve must throw")
        } catch (e: ProviderException) {
            assertTrue(e.message!!.contains("插件没有返回可播放的公网 HTTPS 地址"))
            assertFalse(e.message!!.contains("未通过安全校验"))
        }
    }

    // ── Y8: streams over the 12-item cap ────────────────────────────────────────────────

    @Test fun moreThan12StreamsLoggedAndTruncated() {
        val arr = JSONArray()
        for (i in 1..15) arr.put(JSONObject().put("url", "https://cdn.example.com/v$i.m3u8").put("name", "线路$i"))
        val r = video(JSONObject().put("streams", arr).toString()).resolve(ep())
        assertEquals("only the first 12 streams are kept", 12, r.streams.size)
        assertEquals("https://cdn.example.com/v1.m3u8", r.streams.first().url)
        assertEquals("https://cdn.example.com/v12.m3u8", r.streams.last().url)
        assertTrue("the dropped tail must be logged",
            logs.any { it.contains("插件返回 15 条流") && it.contains("超出上限 12 条") && it.contains("丢弃后 3 条") })
    }

    @Test fun twelveStreamsDoNotLogOverflow() {
        val arr = JSONArray()
        for (i in 1..12) arr.put(JSONObject().put("url", "https://cdn.example.com/v$i.m3u8").put("name", "线路$i"))
        val r = video(JSONObject().put("streams", arr).toString()).resolve(ep())
        assertEquals(12, r.streams.size)
        assertTrue(logs.none { it.contains("超出上限") })
    }

    // ── Y13: detail() total episode cap ─────────────────────────────────────────────────

    private fun detailJson(lineSizes: List<Int>): String {
        val lines = JSONArray()
        for ((li, n) in lineSizes.withIndex()) {
            val eps = JSONArray()
            for (i in 1..n) eps.put(JSONObject().put("id", "e$li-$i").put("name", "第${i}集").put("duration", 90))
            lines.put(JSONObject().put("name", "线路 ${li + 1}").put("episodes", eps))
        }
        return JSONObject().put("title", "测试剧").put("lines", lines).toString()
    }

    @Test fun detailTotalEpisodesCappedAt5000() {
        val d = video(detailJson(listOf(3000, 3000, 3000)))
            .detail(seriesSid = PluginVideo.sid("com.example.test.video", "s1"))
        assertEquals("the third line must be dropped entirely", 2, d.lines.size)
        assertEquals(3000, d.lines[0].episodes.size)
        assertEquals("the second line is cut at the 5000 total budget", 2000, d.lines[1].episodes.size)
        assertEquals(5000, d.lines.sumOf { it.episodes.size })
        assertEquals("episode numbers in a cut line stay contiguous from 1",
            (1..2000).toList(), d.lines[1].episodes.map { it.ep })
        assertTrue("the truncation must be logged with the offered total",
            logs.any { it.contains("集数过多") && it.contains("9000") && it.contains("截断至 5000") })
    }

    @Test fun detailExactly5000EpisodesNotTruncated() {
        val d = video(detailJson(listOf(2500, 2500)))
            .detail(seriesSid = PluginVideo.sid("com.example.test.video", "s1"))
        assertEquals(2, d.lines.size)
        assertEquals(5000, d.lines.sumOf { it.episodes.size })
        assertTrue("at exactly the cap, nothing is truncated and nothing is logged",
            logs.none { it.contains("集数过多") })
    }
}

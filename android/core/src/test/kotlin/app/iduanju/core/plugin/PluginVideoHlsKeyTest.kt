package app.iduanju.core.plugin

import app.iduanju.core.hongguo.HGEpisode
import app.iduanju.core.hongguo.HGStreamKind
import app.iduanju.core.util.NetGuard
import app.iduanju.core.util.ProviderException
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.nio.file.Files
import java.util.Base64

/**
 * P7: an HLS/CENC key that is not exactly 16 bytes of hex must be dropped at parse time (with a
 * log line), like an invalid URL — never carried into HGStream, where it would either play
 * key-less (undecodable video, no diagnosis) or push the stream down the mp4Cenc path on the
 * strength of merely being non-empty.
 *
 * The same rule covers the `hls.keys` Base64 branch: an entry that fails to decode, or decodes
 * to anything other than 16 bytes, drops the stream instead of being silently discarded.
 */
class PluginVideoHlsKeyTest {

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
        val dir = Files.createTempDirectory("plg-hls-key").toFile()
        val inst = PluginInstance(bundle, PluginHost(bundle.manifest, dir), { ScriptedEngine(playJson) })
        return PluginVideo(inst)
    }

    private fun ep() = HGEpisode(1, PluginVideo.epVid("com.example.test.video", "s1", "e1"))

    private val goodStream = """{"url":"https://cdn.example.com/good.m3u8","name":"高清"}"""

    /** play() JSON: one good stream plus one stream carrying [keyJson] (`"key":…` fragment). */
    private fun playJsonWithKey(keyJson: String) =
        """{"streams":[$goodStream,{"url":"https://cdn.example.com/bad.m3u8","name":"加密",$keyJson}]}"""

    @Before fun setup() {
        // The test host is not real: pretend it resolves to a public address so resolve()'s DNS
        // guard passes it (same pattern as PluginVideoResolveLanTest).
        NetGuard.resolverOverride = { listOf("93.184.216.34") }
    }

    @After fun cleanup() { NetGuard.resolverOverride = null }

    private fun assertBadKeyStreamDropped(keyJson: String) {
        val r = video(playJsonWithKey(keyJson)).resolve(ep())
        assertEquals("the invalid-key stream must be dropped, the good one kept", 1, r.streams.size)
        assertEquals("https://cdn.example.com/good.m3u8", r.streams.single().url)
    }

    // ── isValidHlsKeyHex: the rule itself ────────────────────────────────────────────────────

    @Test fun validKeyHexAccepted() {
        assertTrue(PluginVideo.isValidHlsKeyHex("00112233445566778899aabbccddeeff"))
        assertTrue("uppercase hex is still hex", PluginVideo.isValidHlsKeyHex("00112233445566778899AABBCCDDEEFF"))
    }

    @Test fun oddLengthHexRejected() {
        assertFalse(PluginVideo.isValidHlsKeyHex("00112233445566778899aabbccddeef"))
        assertFalse(PluginVideo.isValidHlsKeyHex("abc"))
    }

    @Test fun nonHexRejected() {
        assertFalse(PluginVideo.isValidHlsKeyHex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"))
        assertFalse(PluginVideo.isValidHlsKeyHex("00112233445566778899aabbccddeefg"))
    }

    @Test fun wrongLengthHexRejected() {
        assertFalse("8 bytes is not 16", PluginVideo.isValidHlsKeyHex("0011223344556677"))
        assertFalse("32 bytes is not 16", PluginVideo.isValidHlsKeyHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"))
        assertFalse("empty is not a key", PluginVideo.isValidHlsKeyHex(""))
    }

    // ── resolve(): top-level `key` ──────────────────────────────────────────────────────────

    @Test fun oddLengthKeyStreamDropped() {
        assertBadKeyStreamDropped(""""key":"abc"""")
    }

    @Test fun nonHexKeyStreamDropped() {
        assertBadKeyStreamDropped(""""key":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"""")
    }

    @Test fun shortKeyStreamDropped() {
        assertBadKeyStreamDropped(""""key":"0011223344556677"""")
    }

    @Test fun longKeyStreamDropped() {
        assertBadKeyStreamDropped(""""key":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"""")
    }

    @Test fun garbageKeyDoesNotBecomeMp4Cenc() {
        // A single mp4 stream with a garbage key must be dropped outright, not kept as mp4Cenc.
        val v = video("""{"streams":[{"url":"https://cdn.example.com/v.mp4","name":"原画","key":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}]}""")
        try {
            v.resolve(ep())
            fail("all streams dropped, resolve must throw")
        } catch (e: ProviderException) {
            // Y7: the stream WAS returned, but dropped by the key guard — the error must say
            // so ("未通过安全校验（已丢弃 1 条）"), not claim the plugin returned nothing.
            assertTrue(e.message!!.contains("插件返回的地址未通过安全校验（已丢弃 1 条）"))
        }
    }

    @Test fun validKeyStreamKeptAsMp4Cenc() {
        // .mp4 URL (no "hls" format): a validated key is what routes this to mp4Cenc.
        val r = video("""{"streams":[$goodStream,{"url":"https://cdn.example.com/bad.mp4","name":"加密","key":"00112233445566778899aabbccddeeff"}]}""").resolve(ep())
        assertEquals(2, r.streams.size)
        val s = r.streams.single { it.url.endsWith("bad.mp4") }
        assertEquals("00112233445566778899aabbccddeeff", s.key)
        assertEquals(HGStreamKind.mp4Cenc, s.kind)
    }

    @Test fun validKeyWithHlsFormatStaysHls() {
        val r = video("""{"streams":[$goodStream,{"url":"https://cdn.example.com/bad.m3u8","name":"加密","format":"hls","key":"00112233445566778899aabbccddeeff"}]}""").resolve(ep())
        assertEquals(2, r.streams.size)
        val s = r.streams.single { it.url.endsWith("bad.m3u8") }
        assertEquals(HGStreamKind.hls, s.kind)
        assertEquals("00112233445566778899aabbccddeeff", s.key)
    }

    // ── resolve(): `hls.keys` Base64 branch ─────────────────────────────────────────────────

    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    @Test fun hlsKeysValidBase64Kept() {
        val keyB64 = b64(ByteArray(16) { it.toByte() })
        val r = video("""{"streams":[$goodStream,{"url":"https://cdn.example.com/bad.m3u8","name":"加密","hls":{"keys":{"k1":"$keyB64"}}}]}""").resolve(ep())
        assertEquals(2, r.streams.size)
        val s = r.streams.single { it.url.endsWith("bad.m3u8") }
        assertEquals("000102030405060708090a0b0c0d0e0f", s.key)
    }

    @Test fun hlsKeysInvalidBase64StreamDropped() {
        assertBadKeyStreamDropped(""""hls":{"keys":{"k1":"!!!not-base64!!!"}}""")
    }

    @Test fun hlsKeysShortDecodedStreamDropped() {
        val shortB64 = b64(ByteArray(8) { it.toByte() })
        assertBadKeyStreamDropped(""""hls":{"keys":{"k1":"$shortB64"}}""")
    }
}

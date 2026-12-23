package app.iduanju.core.plugin

import app.iduanju.core.util.PluginLanGuard
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.net.UnknownHostException
import java.nio.file.Files
import java.util.concurrent.TimeUnit

/**
 * Y9/Y10/Y12 regression tests (no network: the sandbox blocks JVM direct TCP, including
 * loopback, so the Y12 transport behaviour is pinned at the guard unit level — lookup and
 * intercept decisions plus the client wiring — exactly like PluginVideoResolveLanTest does
 * for the player-side guard; a live end-to-end redirect hop belongs on the user's computer).
 */
class PluginRuntimeLimitsTest {

    private val manifestJSON = """{"schema":1,"id":"com.example.test.video","name":"Test","version":"1.0.0","author":{"name":"t"},
        "type":"video","adult":false,"minAppVersion":"1.0","entry":"main.js","permissions":{"http":["*.example.com"]},
        "capabilities":["home","detail","play"]}"""

    private fun bundle() = PluginBundle.parse(
        JSONObject().put("manifest", JSONObject(manifestJSON))
            .put("files", JSONObject().put("main.js", "export default { play() {} }")).toString()
    )

    private fun host(): PluginHost {
        val b = bundle()
        return PluginHost(b.manifest, Files.createTempDirectory("plg-limits").toFile())
    }

    /** Fake engine: `__idjCall("play", …)` answers with the canned JSON, nothing else runs JS. */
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

    private fun callPlay(resultJson: String): Any {
        val b = bundle()
        val inst = PluginInstance(b, PluginHost(b.manifest, Files.createTempDirectory("plg-limits").toFile()), { ScriptedEngine(resultJson) })
        return try { inst.call("play", JSONObject()) } finally { inst.close() }
    }

    // ── Y9: plugin call result JSON cap ──────────────────────────────────────────────

    @Test fun oversizedCallResultThrowsEMemory() {
        val big = "\"" + "x".repeat(9 * 1024 * 1024) + "\"" // 9 MiB JSON string, over the 8 MiB cap
        try {
            callPlay(big)
            fail("result over the cap must throw E_MEMORY")
        } catch (e: PluginException) {
            assertEquals("E_MEMORY", e.code)
        }
    }

    @Test fun callResultAtCapStillParses() {
        // Exactly MAX_RESULT_JSON_CHARS: passes the cap, parses to a String.
        val atCap = "\"" + "x".repeat(PluginInstance.MAX_RESULT_JSON_CHARS - 2) + "\""
        assertEquals(PluginInstance.MAX_RESULT_JSON_CHARS, atCap.length)
        val r = callPlay(atCap)
        assertTrue(r is String)
        assertEquals(PluginInstance.MAX_RESULT_JSON_CHARS - 2, (r as String).length)
    }

    @Test fun smallCallResultStillWorks() {
        val r = callPlay("""{"items":[1,2,3]}""")
        assertTrue(r is JSONObject)
        assertEquals(3, (r as JSONObject).getJSONArray("items").length())
    }

    // ── Y10: html.parse text cap ─────────────────────────────────────────────────────

    @Test fun oversizedHtmlParseThrowsEMemory() {
        val h = host()
        val args = JSONObject().put("text", "x".repeat(9 * 1024 * 1024)).put("base", "").toString()
        try {
            h.handle("html.parse", args)
            fail("HTML over the cap must throw E_MEMORY")
        } catch (e: PluginException) {
            assertEquals("E_MEMORY", e.code)
        }
    }

    @Test fun smallHtmlParseStillWorks() {
        val h = host()
        val args = JSONObject().put("text", "<p>hi</p>").put("base", "").toString()
        assertEquals("1", h.handle("html.parse", args))
        // handle() returns JSON-encoded values, so a string comes back quoted.
        assertEquals("\"hi\"", h.handle("html.text", JSONObject().put("id", 1).toString()))
    }

    // ── Y12: PluginLanGuard (Dns filter + network interceptor) ───────────────────────

    @Test fun guardDnsRefusesLoopbackHosts() {
        try { PluginLanGuard.lookup("127.0.0.1"); fail("lookup must refuse 127.0.0.1") }
        catch (e: UnknownHostException) { assertTrue(e.message!!.contains("127.0.0.1")) }
        try { PluginLanGuard.lookup("localhost"); fail("lookup must refuse localhost") }
        catch (e: UnknownHostException) { assertTrue(e.message!!.contains("localhost")) }
    }

    /** Minimal fake chain: records whether proceed() was ever called. */
    private class FakeChain(private val req: Request, private val resp: Response) : Interceptor.Chain {
        var proceeded = false
        override fun request(): Request = req
        override fun proceed(request: Request): Response { proceeded = true; return resp }
        override fun connection(): okhttp3.Connection? = null
        override fun call(): okhttp3.Call = throw UnsupportedOperationException()
        override fun connectTimeoutMillis(): Int = 0
        override fun withConnectTimeout(timeout: Int, unit: TimeUnit): Interceptor.Chain = this
        override fun readTimeoutMillis(): Int = 0
        override fun withReadTimeout(timeout: Int, unit: TimeUnit): Interceptor.Chain = this
        override fun writeTimeoutMillis(): Int = 0
        override fun withWriteTimeout(timeout: Int, unit: TimeUnit): Interceptor.Chain = this
    }

    private fun okResponse(req: Request): Response = Response.Builder().request(req)
        .protocol(okhttp3.Protocol.HTTP_1_1).code(200).message("OK")
        .body("".toResponseBody(null)).build()

    private fun guardRefuses(url: String) {
        val req = Request.Builder().url(url).build()
        val chain = FakeChain(req, okResponse(req))
        try {
            PluginLanGuard.intercept(chain)
            fail("guard must refuse $url")
        } catch (e: UnknownHostException) {
            assertTrue(e.message!!.contains("不允许访问内网地址"))
        }
        assertFalse("guard must not proceed to $url", chain.proceeded)
    }

    @Test fun guardInterceptorRefusesPrivateTargets() {
        guardRefuses("http://127.0.0.1:9999/secret")
        guardRefuses("http://192.168.1.1/")
        guardRefuses("http://169.254.169.254/latest/meta-data/")
        guardRefuses("http://localhost:9999/secret")
        guardRefuses("http://[::1]/secret")
    }

    @Test fun guardInterceptorAllowsPublicAddress() {
        val req = Request.Builder().url("https://93.184.216.34/v.m3u8").build()
        val chain = FakeChain(req, okResponse(req))
        val resp = PluginLanGuard.intercept(chain)
        assertEquals(200, resp.code)
        assertTrue(chain.proceeded)
    }

    @Test fun pluginHttpClientIsWiredThroughGuard() {
        val h = host()
        val field = PluginHost::class.java.getDeclaredField("baseHttp").apply { isAccessible = true }
        val client = field.get(h) as OkHttpClient
        assertSame("baseHttp must resolve through the guard Dns", PluginLanGuard, client.dns)
        assertTrue("baseHttp must run the guard network interceptor", client.networkInterceptors.contains(PluginLanGuard))
    }
}

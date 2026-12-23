package app.iduanju.core.plugin

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files

/**
 * F12: `http.request` with `responseType: "json"` must throw E_PARSE when the body is not valid
 * JSON, instead of silently returning a null body with status 200 (which plugins misread as a
 * successful empty response). Checked first: no existing test depends on the old null behaviour —
 * the only responseType=json tests (PluginHostTest.httpRedirectGuardAndSecrets, PluginHostLiveTest)
 * both use valid JSON fixtures/responses.
 */
class PluginJsonResponseTest {

    private fun manifestJSON() = """{"schema":1,"id":"com.example.jsontest","name":"JsonTest","version":"1.0.0","author":{"name":"t"},
        "type":"video","adult":false,"minAppVersion":"1.0","entry":"main.js","permissions":{"http":["*.example.com"]},
        "capabilities":["home","detail","play"],"settings":[]}"""

    private fun host(body: ByteArray, status: Int = 200): PluginHost {
        val m = PluginManifest.decode(manifestJSON())
        val h = PluginHost(m, Files.createTempDirectory("plg-json").toFile())
        h.fixture = { _, _ -> Triple(status, mapOf("content-type" to "application/json"), body) }
        return h
    }

    private fun reqJson(h: PluginHost) = h.handle(
        "http.request",
        JSONObject().put("url", "https://www.example.com/api").put("responseType", "json").toString(),
    )!!

    @Test fun htmlErrorPageWithJsonResponseTypeThrowsParseError() {
        val h = host("<html><head><title>Just a moment...</title></head></html>".toByteArray())
        try {
            reqJson(h)
            fail("expected E_PARSE for an HTML body with responseType=json")
        } catch (e: PluginException) {
            assertEquals("E_PARSE", e.code)
        }
    }

    @Test fun truncatedJsonThrowsParseError() {
        val h = host("{\"data\": [1, 2,".toByteArray())
        try {
            reqJson(h)
            fail("expected E_PARSE for truncated JSON")
        } catch (e: PluginException) {
            assertEquals("E_PARSE", e.code)
        }
    }

    @Test fun validJsonStillParses() {
        val h = host("{\"ok\":true,\"n\":3}".toByteArray())
        val r = JSONObject(reqJson(h))
        assertEquals(200, r.getInt("status"))
        assertTrue(r.getJSONObject("body").getBoolean("ok"))
        assertEquals(3, r.getJSONObject("body").getInt("n"))
    }

    @Test fun literalJsonNullIsStillNullNotAnError() {
        // "null" is valid JSON; only malformed bodies must throw.
        val h = host("null".toByteArray())
        val r = JSONObject(reqJson(h))
        assertEquals(200, r.getInt("status"))
        assertTrue(r.isNull("body"))
    }

    @Test fun textResponseTypeStillReturnsRawHtml() {
        val h = host("<html>error page</html>".toByteArray())
        val r = JSONObject(h.handle(
            "http.request",
            JSONObject().put("url", "https://www.example.com/api").toString(),
        )!!)
        assertEquals("<html>error page</html>", r.getString("body"))
    }
}

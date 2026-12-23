package app.iduanju.core.plugin

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.nio.file.Files

/**
 * F9: an outer E_TIMEOUT that fires while the plugin call is blocked waiting for the user to
 * finish interactive site verification must NOT count toward the 3-strike auto-disable watchdog.
 * The timeout itself is still reported to the caller; only the watchdog counting is skipped.
 * (Option b from the bug report — lengthening the outer timeout would mean reworking run()'s
 * fixed Future.get deadline; iOS avoids the problem because its script timeout excludes host
 * calls, STV/Plugins/PluginRuntime.swift:459.)
 */
class PluginVerifyTimeoutTest {

    private val challengeHtml =
        "<html><head><title>Just a moment...</title></head><body>challenge-platform</body></html>"

    private fun manifestJSON() = """{"schema":1,"id":"com.example.verify","name":"Verify","version":"1.0.0","author":{"name":"t"},
        "type":"video","adult":false,"minAppVersion":"1.0","entry":"main.js","permissions":{"http":["*.example.com"],"cloudflare":false},
        "capabilities":["home","detail","play"],"settings":[]}"""

    private fun bundle(): PluginBundle = PluginBundle.parse(
        JSONObject().put("manifest", JSONObject(manifestJSON()))
            .put("files", JSONObject().put("main.js", "export default { home() {} }")).toString()
    )

    /** Engine whose only plugin call does a real http.request that hits a CF challenge page. */
    private class VerifyEngine(private val host: PluginHost) : PluginEngine {
        private var result = "{}"
        override fun install(hostRaw: (String, String) -> String?) {}
        override fun eval(src: String, name: String): Any? {
            return when {
                src.startsWith("__idjCall(") -> {
                    // Runs on the plugin thread, like a real plugin calling host.http.request.
                    result = host.handle(
                        "http.request",
                        JSONObject().put("url", "https://www.example.com/page").toString(),
                    ) ?: "null"
                    null
                }
                // __idjCall protocol: call() reads these two globals after the call settles.
                src == "globalThis.__idjState" -> "ok"
                src == "globalThis.__idjResult" -> result
                else -> null
            }
        }
        override fun close() {}
    }

    private fun instance(host: PluginHost, outcomes: MutableList<PluginException?>): PluginInstance =
        PluginInstance(bundle(), host, { VerifyEngine(host) }, onOutcome = { outcomes += it })

    @Test fun timeoutDuringInteractiveVerificationIsNotCounted() {
        val host = PluginHost(bundle().manifest, Files.createTempDirectory("plg-verify").toFile())
        host.fixture = { _, _ -> Triple(403, emptyMap<String, String>(), challengeHtml.toByteArray()) }
        // The user takes 3 s to complete verification; the outer call budget is only 0.5 s.
        host.onVerifyRequired = {
            try { Thread.sleep(3_000) } catch (_: InterruptedException) { /* run() cancelled us */ }
            true
        }
        val outcomes = mutableListOf<PluginException?>()
        val inst = instance(host, outcomes)
        try {
            inst.call("home", JSONObject(), timeout = 0.5)
            fail("expected E_TIMEOUT")
        } catch (e: PluginException) {
            assertEquals("E_TIMEOUT", e.code)
        } finally {
            inst.close()
        }
        assertTrue("the wait must have been recorded", host.verificationWaitedThisCall)
        assertTrue("a verification timeout must not reach the watchdog", outcomes.isEmpty())
    }

    @Test fun fastVerificationStillReportsNormalOutcome() {
        val host = PluginHost(bundle().manifest, Files.createTempDirectory("plg-verify").toFile())
        var calls = 0
        host.fixture = { _, _ ->
            calls++
            if (calls == 1) Triple(403, emptyMap<String, String>(), challengeHtml.toByteArray())
            else Triple(200, emptyMap<String, String>(), "hello".toByteArray())
        }
        host.onVerifyRequired = { true }
        val outcomes = mutableListOf<PluginException?>()
        val inst = instance(host, outcomes)
        try {
            inst.call("home", JSONObject(), timeout = 5.0)
        } finally {
            inst.close()
        }
        assertEquals("success after a quick verification reports a null outcome", listOf<PluginException?>(null), outcomes)
    }
}

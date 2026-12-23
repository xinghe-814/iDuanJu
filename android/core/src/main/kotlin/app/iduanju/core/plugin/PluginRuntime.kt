package app.iduanju.core.plugin

import org.json.JSONObject
import org.json.JSONTokener
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * A JavaScript engine the runtime can drive (QuickJS on Android; a fake in JVM tests). All calls happen on the
 * instance's single plugin thread. `__hostRaw(name, argsJSON)` must be installed as a global that forwards to [host]
 * and returns its string (JS `undefined` for null).
 */
interface PluginEngine {
    fun install(hostRaw: (String, String) -> String?)
    /** Evaluates a classic script; returns String/Number/Boolean or null. Throws on a JS error. */
    fun eval(src: String, name: String): Any?
    fun close()
}

/** JS glue shared by every engine: error envelope around the iOS prelude, `export default` capture, promise-settling call. */
object PluginGlue {
    const val ERR = "\u0001E"

    /** iOS PluginPrelude.source, fed with a `__host` that turns the host error envelope into a thrown Error with `.code`. */
    val prelude: String = """
globalThis.__host = (function (hr) { return function (n, a) {
  const r = hr(n, a);
  if (typeof r === 'string' && r.charCodeAt(0) === 1) { const e = JSON.parse(r.slice(2)); const err = new Error(e.message); err.code = e.code; throw err; }
  return r === null || r === undefined || r === '' ? undefined : r;
}; })(globalThis.__hostRaw);
""" + PRELUDE + """
(function () {
  delete globalThis.__hostRaw;
  try { delete globalThis.eval; } catch (e) {}
  try { Object.defineProperty(Function.prototype, 'constructor', { value: undefined, writable: false, configurable: false }); } catch (e) {}
  globalThis.__idjCall = function (fn, argJSON) {
    globalThis.__idjState = 'pending'; globalThis.__idjResult = '';
    const done = (st, v) => { globalThis.__idjState = st; globalThis.__idjResult = v; };
    const p = globalThis.__plugin;
    if (!p || typeof p[fn] !== 'function') { done('error', JSON.stringify({ code: 'E_UNSUPPORTED', message: '插件未实现 ' + fn })); return; }
    Promise.resolve().then(() => p[fn](JSON.parse(argJSON))).then(
      (v) => done('ok', JSON.stringify(v === undefined ? null : v)),
      (e) => done('error', JSON.stringify({ code: (e && e.code) || 'E_INTERNAL', message: String((e && e.message) || e) })));
  };
  globalThis.__idjHas = function (fn) { const p = globalThis.__plugin; return !!(p && typeof p[fn] === 'function'); };
})();
"""

    /** ES module `export default {…}` → global (plugins may not import/export anything else; iOS sandbox has no loader either). */
    fun script(source: String): String {
        if (Regex("^\\s*import\\s", RegexOption.MULTILINE).containsMatchIn(source)) throw PluginException("E_INSTALL", "插件不能使用 import")
        val n = Regex("^(\\s*)export\\s+default\\s+", RegexOption.MULTILINE)
        if (!n.containsMatchIn(source)) throw PluginException("E_INSTALL", "入口文件必须 export default 一个对象")
        val s = n.replaceFirst(source, "$1globalThis.__plugin = ")
        if (Regex("^\\s*export\\s", RegexOption.MULTILINE).containsMatchIn(s)) throw PluginException("E_INSTALL", "入口文件只能有一个 export default")
        return "(function(){'use strict';\n$s\n})();"
    }

    const val PRELUDE = """
(function (h) {
  'use strict';
  const call = (n, a) => { const r = h(n, JSON.stringify(a === undefined ? null : a)); return r === undefined ? undefined : JSON.parse(r); };
  const deepFreeze = (o) => { for (const k of Object.getOwnPropertyNames(o)) { const v = o[k]; if (v && typeof v === 'object' && !Object.isFrozen(v)) deepFreeze(v); } return Object.freeze(o); };
  const node = (id) => Object.freeze({
    text: () => call('html.text', { id }),
    html: () => call('html.html', { id }),
    outerHtml: () => call('html.outer', { id }),
    attr: (k) => call('html.attr', { id, k: String(k) }),
    select: (q) => call('html.select', { id, q: String(q) }).map(node),
    selectFirst: (q) => { const r = call('html.select', { id, q: String(q), first: true }); return r.length ? node(r[0]) : null; }
  });
  const opt = (o, extra) => Object.assign({}, o || {}, extra);
  const host = {
    version: call('host.version'),
    has: (cap) => call('host.has', { cap: String(cap) }),
    http: {
      request: async (o) => call('http.request', o || {}),
      get: async (url, o) => call('http.request', opt(o, { url: String(url) })),
      post: async (url, body, o) => call('http.request', opt(o, { url: String(url), method: 'POST', body: body })),
      allowed: (url) => call('http.allowed', { url: String(url) })
    },
    cookie: {
      get: (url, name) => call('cookie.get', { url: String(url), name: name == null ? '' : String(name) }),
      set: (url, name, value) => { call('cookie.set', { url: String(url), name: String(name), value: value == null ? '' : String(value) }); }
    },
    html: { parse: (text, baseUrl) => node(call('html.parse', { text: text == null ? '' : String(text), base: baseUrl ? String(baseUrl) : '' })) },
    url: {
      resolve: (base, rel) => call('url.resolve', { base: String(base), rel: String(rel) }),
      encodeForm: (obj) => Object.keys(obj || {}).map(k => encodeURIComponent(k) + '=' + encodeURIComponent(obj[k] == null ? '' : String(obj[k]))).join('&')
    },
    crypto: {
      md5: (s, o) => call('crypto.hash', opt(o, { alg: 'md5', data: String(s) })),
      sha1: (s, o) => call('crypto.hash', opt(o, { alg: 'sha1', data: String(s) })),
      sha256: (s, o) => call('crypto.hash', opt(o, { alg: 'sha256', data: String(s) })),
      sha512: (s, o) => call('crypto.hash', opt(o, { alg: 'sha512', data: String(s) })),
      hmac: (alg, key, data, o) => call('crypto.hmac', opt(o, { alg: String(alg), key: String(key), data: String(data) })),
      aes: (o) => call('crypto.aes', o || {}),
      rsa: (o) => call('crypto.rsa', o || {}),
      randomHex: (n) => call('crypto.random', { n: n | 0 })
    },
    codec: {
      base64Encode: (s, o) => call('codec.convert', opt(o, { data: String(s), from: (o && o.from) || 'utf8', to: 'base64' })),
      base64Decode: (s, o) => call('codec.convert', opt(o, { data: String(s), from: 'base64', to: (o && o.to) || 'utf8' })),
      hexEncode: (s, o) => call('codec.convert', opt(o, { data: String(s), from: (o && o.from) || 'utf8', to: 'hex' })),
      convert: (s, from, to) => call('codec.convert', { data: String(s), from: String(from), to: String(to) }),
      gunzip: (b64) => call('codec.gunzip', { data: String(b64) }),
      unpackPacker: (js) => call('codec.unpack', { js: String(js) })
    },
    m3u8: { parse: (text, baseUrl) => call('m3u8.parse', { text: String(text), base: baseUrl ? String(baseUrl) : '' }) },
    rss: { parse: (text, sourceUrl) => call('rss.parse', { text: String(text), sourceUrl: String(sourceUrl || '') }) },
    file: {
      pick: async (o) => call('file.pick', o || {}),
      readText: async (o) => call('file.readText', o || {}),
      readBytes: async (o) => call('file.readBytes', o || {}),
      stat: async (o) => call('file.stat', o || {}),
      write: async (o) => call('file.write', o || {})
    },
    stream: {
      openHttp: async (o) => call('stream.openHttp', o || {}),
      openWebSocket: async (o) => call('stream.openWebSocket', o || {}),
      next: async (o) => call('stream.next', o || {}),
      send: async (o) => call('stream.send', o || {}),
      close: async (o) => call('stream.close', o || {})
    },
    web: {
      open: async (url) => call('web.open', { url: String(url) }),
      navigate: async (url) => call('web.navigate', { url: String(url) }),
      back: async () => call('web.back', {}), forward: async () => call('web.forward', {}), reload: async () => call('web.reload', {}),
      query: async (selector) => call('web.query', { selector: String(selector) }),
      queryAll: async (selector) => call('web.queryAll', { selector: String(selector) }),
      click: async (selector) => call('web.click', { selector: String(selector) }),
      fill: async (selector, value) => call('web.fill', { selector: String(selector), value: String(value) }),
      select: async (selector, value) => call('web.select', { selector: String(selector), value: String(value) }),
      check: async (selector, checked) => call('web.check', { selector: String(selector), checked: !!checked }),
      scroll: async (x, y) => call('web.scroll', { x: x || 0, y: y || 0 }),
      waitFor: async (selector, timeoutMs) => call('web.waitFor', { selector: String(selector), timeoutMs: timeoutMs || 10000 }),
      extract: async (selector) => call('web.extract', { selector: String(selector) }),
      evaluate: async (script) => call('web.evaluate', { script: String(script) }),
      screenshot: async () => call('web.screenshot', {}), close: async () => call('web.close', {})
    },
    tool: {
      progress: (value, text) => call('tool.progress', { value: value, text: text || '' }),
      isCancelled: () => call('tool.isCancelled', {}),
      share: (o) => call('tool.share', o || {}), download: (o) => call('tool.download', o || {}), open: (o) => call('tool.open', o || {})
    },
    storage: {
      get: (k) => call('storage.get', { k: String(k) }),
      set: (k, v) => { call('storage.set', { k: String(k), v: v === undefined ? null : v }); },
      remove: (k) => { call('storage.remove', { k: String(k) }); }
    },
    settings: call('settings.all') || {},
    error: (code, message) => { const e = new Error(String(message == null ? code : message)); e.code = String(code); return e; },
    log: (...a) => { call('log', { m: a.map(x => typeof x === 'string' ? x : JSON.stringify(x)).join(' ') }); }
  };
  deepFreeze(host);
  Object.defineProperty(globalThis, 'host', { value: host, enumerable: false, writable: false, configurable: false });
  const con = Object.freeze({ log: host.log, info: host.log, warn: host.log, error: host.log });
  Object.defineProperty(globalThis, 'console', { value: con, enumerable: false, writable: false, configurable: false });
})(globalThis.__host);
delete globalThis.__host;
"""
}

/** iOS PluginStore.recordOutcome (STV/Plugins/PluginStore.swift:316-330): consecutive E_TIMEOUT /
 * E_MEMORY failures disable the plugin; any other outcome resets the count. Pure state machine so
 * the rule is JVM-testable; [app.iduanju.plugin.PluginStore] persists [failures] in `Installed`.
 */
class PluginFailureTracker(initialFailures: Int = 0, val threshold: Int = 3) {
    var failures: Int = initialFailures
        private set
    val disabled: Boolean get() = failures >= threshold

    /** Records one call outcome; returns true once the disable threshold is reached. */
    fun record(error: PluginException?): Boolean {
        if (error != null && error.code in WATCHDOG_CODES) failures++ else failures = 0
        return disabled
    }

    companion object {
        val WATCHDOG_CODES = setOf("E_TIMEOUT", "E_MEMORY")
    }
}

/** One loaded plugin: its own thread, engine context and host (iOS PluginInstance). */
class PluginInstance(
    val bundle: PluginBundle,
    val host: PluginHost,
    engineFactory: () -> PluginEngine,
    /** Called after every counted [call] with null on success or the thrown [PluginException] (iOS `PluginRuntime.call` watchdog bookkeeping; skipped when `countWatchdog=false`). */
    private val onOutcome: ((PluginException?) -> Unit)? = null,
) {
    companion object {
        /**
         * Y9: cap on the plugin call result JSON (chars). The JS string already occupies the
         * 64 MB QuickJS heap and is copied to a UTF-16 Java String (~2 bytes/char) before this
         * check, so the cap cannot prevent that copy — but it bounds the JSONTokener parse
         * amplification: the JSONObject/JSONArray tree is typically several times the source
         * text, and the per-call `PluginOut.objs(..., 500)` truncations only run after the
         * parse has already peaked. 8 MB chars ≈ 16 MB String + a parse tree in the tens of
         * MB; normal plugin results are KB-scale, so 8 MB leaves ample headroom. Over the cap
         * throws E_MEMORY, which [PluginFailureTracker] counts toward the 3-strike auto-disable.
         */
        const val MAX_RESULT_JSON_CHARS = 8 * 1024 * 1024
    }
    constructor(bundle: PluginBundle, host: PluginHost, engineFactory: () -> PluginEngine) : this(bundle, host, engineFactory, null)
    private val thread: ExecutorService = Executors.newSingleThreadExecutor { r -> Thread(r, "plugin-" + bundle.manifest.id).apply { isDaemon = true } }
    private var engine: PluginEngine? = null
    @Volatile var broken: String? = null; private set

    init {
        run(15.0) {
            val e = engineFactory()
            e.install { n, a ->
                try { host.handle(n, a) } catch (x: PluginException) { PluginGlue.ERR + x.json() }
                catch (x: Exception) { PluginGlue.ERR + PluginException("E_INTERNAL", x.message ?: x.toString()).json() }
            }
            e.eval(PluginGlue.prelude, "prelude.js")
            e.eval(PluginGlue.script(bundle.source), bundle.manifest.entry)
            engine = e
        }
    }

    @Volatile private var abandoned = false

    private fun <T> run(timeout: Double, f: () -> T): T {
        broken?.let { throw PluginException("E_INTERNAL", it) }
        val fut = thread.submit(Callable {
            try {
                f()
            } finally {
                if (abandoned) {
                    runCatching { engine?.close() }
                    engine = null
                }
            }
        })
        return try { fut.get((timeout * 1000).toLong(), TimeUnit.MILLISECONDS) }
        catch (_: TimeoutException) {
            abandoned = true
            broken = "插件执行超时，已停用（重新打开 App 后恢复）"; fut.cancel(true); thread.shutdownNow()
            throw PluginException("E_TIMEOUT", "${timeout.toInt()}s")
        } catch (e: java.util.concurrent.ExecutionException) {
            val c = e.cause
            throw if (c is PluginException) c else PluginException("E_INTERNAL", c?.message ?: c.toString())
        }
    }

    fun has(fn: String): Boolean = run(5.0) { engine?.eval("__idjHas(${JSONObject.quote(fn)})", "has.js") == true }

    /** Calls `default[fn](arg)`; returns the parsed JSON result (JSONObject/JSONArray/primitive/JSONObject.NULL).
     * [countWatchdog] mirrors iOS `PluginRuntime.call(countWatchdog:)` — false for calls that must not
     * count toward auto-disable (suggestions, auth/account, and all novel calls on iOS). */
    fun call(fn: String, arg: JSONObject, timeout: Double = 30.0, countWatchdog: Boolean = true): Any {
        val result: Any
        try {
            result = run(timeout) {
                val e = engine ?: throw PluginException("E_INTERNAL", "插件已停用")
                host.beginCall()
                try {
                    e.eval("__idjCall(${JSONObject.quote(fn)}, ${JSONObject.quote(arg.toString())})", "call.js")
                    val st = e.eval("globalThis.__idjState", "st.js")?.toString()
                    val r = e.eval("globalThis.__idjResult", "r.js")?.toString() ?: ""
                    when (st) {
                        "ok" -> {
                            // Y9: bound the parse before JSONTokener amplifies the text into an
                            // object tree (see MAX_RESULT_JSON_CHARS).
                            if (r.length > MAX_RESULT_JSON_CHARS) throw PluginException("E_MEMORY", "插件返回结果过大（${r.length} 字符，超过 ${MAX_RESULT_JSON_CHARS / 1024 / 1024}MB）")
                            JSONTokener(r.ifEmpty { "null" }).nextValue()
                        }
                        "error" -> throw PluginException.fromJSON(r)
                        else -> throw PluginException("E_INTERNAL", "插件 Promise 未完成（$fn）")
                    }
                } finally { host.endCall() }
            }
        } catch (e: PluginException) {
            // F9 (option b): a timeout that fired while the call was blocked waiting for the user
            // to complete interactive/CF verification is the user's slowness, not the plugin's —
            // do not report it to the watchdog, so it cannot count toward the 3-strike
            // auto-disable. The E_TIMEOUT itself is still thrown to the caller; only the
            // counting is skipped. (Lengthening the outer timeout instead would mean reworking
            // run()'s fixed Future.get deadline and risks unbounded waits; iOS avoids this
            // entirely because its script timeout excludes host calls.)
            val verificationTimeout = e.code == "E_TIMEOUT" && host.verificationWaitedThisCall
            if (countWatchdog && !verificationTimeout) onOutcome?.invoke(e)
            throw e
        }
        if (countWatchdog) onOutcome?.invoke(null)
        return result
    }

    fun close() {
        abandoned = true
        try { thread.submit { engine?.close(); engine = null }.get(2, TimeUnit.SECONDS) } catch (_: Exception) {}
        thread.shutdownNow()
    }
}

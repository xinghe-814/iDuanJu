package app.iduanju.core.plugin

import app.iduanju.core.util.Base64Codec
import app.iduanju.core.util.CFDetect
import app.iduanju.core.util.NetGuard
import app.iduanju.core.util.PluginLanGuard
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import org.jsoup.Jsoup
import org.jsoup.nodes.Element
import java.io.ByteArrayInputStream
import java.io.File
import java.net.URI
import java.nio.charset.Charset
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Host side of idj1 (iOS PluginHostContext + PluginNet + PluginHTML + PluginCrypto), engine-agnostic:
 * the JS engine calls `__host(name, argsJSON)` → [handle] → JSON string (or throws [PluginException]).
 * Network: allow-listed domains only, http/https on 80/443, no IP literals / private ranges, every redirect hop checked,
 * cookies from the plugin's own jar, ≤60 requests per call, ≤360 per minute, ≤20 MB bodies.
 */
class PluginHost(
    val manifest: PluginManifest,
    private val dir: File,
    private val settings: Map<String, String> = emptyMap(),
    extraDomains: List<String> = emptyList(),
    private val secrets: (String) -> String? = { null },
    val log: (String) -> Unit = {},
) {
    val id get() = manifest.id
    private val extraDomainsSet = LinkedHashSet(extraDomains.mapNotNull { DomainRule.parse(it)?.text })
    @Volatile private var policy = DomainPolicy(manifest.httpDomains + extraDomainsSet)
    @Volatile private var mediaPolicy = DomainPolicy(manifest.mediaDomains + manifest.httpDomains + extraDomainsSet)
    private val cookiesFile = File(dir, "cookies.json")
    private val cookies = HashMap<String, MutableList<Cookie>>()
    private val pendingExtraCookies = ThreadLocal<Map<String, String>?>()
    private val jar = object : CookieJar {
        override fun loadForRequest(url: HttpUrl): List<Cookie> = synchronized(cookies) {
            val now = System.currentTimeMillis()
            val matched = cookies.values.flatten().filter { it.matches(url) && it.expiresAt > now }.toMutableList()
            val seen = matched.mapTo(HashSet()) { it.name }
            if (manifest.cookieShare.isNotEmpty() && url.isHttps) {
                val targetHost = url.host.lowercase()
                for (rule in manifest.cookieShare) {
                    val toHit = rule.to.any { DomainRule.parse(it)?.matches(targetHost) == true }
                    val fromRule = DomainRule.parse(rule.from)
                    if (!toHit || fromRule == null) continue
                    val fromHost = rule.from.lowercase().removePrefix("*.")
                    val names = rule.names.toSet()
                    for (c in cookies.values.flatten()) {
                        if (c.expiresAt <= now) continue
                        if (c.name !in names || c.name in seen) continue
                        val cHost = c.domain.lowercase().trimStart('.')
                        val parentMatch = !c.hostOnly && cHost.isNotEmpty() && (fromHost == cHost || fromHost.endsWith(".$cHost"))
                        if (fromRule.matches(cHost) || parentMatch) {
                            matched.add(c)
                            seen.add(c.name)
                        }
                    }
                }
            }
            val extra = pendingExtraCookies.get()
            if (!extra.isNullOrEmpty()) {
                for ((k, v) in extra.entries.sortedBy { it.key }) {
                    if (k in seen) continue
                    runCatching {
                        Cookie.Builder().name(k).value(v).domain(url.host).path("/").build()
                    }.getOrNull()?.let {
                        matched.add(it)
                        seen.add(k)
                    }
                }
            }
            matched
        }
        override fun saveFromResponse(url: HttpUrl, incoming: List<Cookie>) {
            synchronized(this@PluginHost.cookies) {
                val now = System.currentTimeMillis()
                for (c in incoming) {
                    val l = this@PluginHost.cookies.getOrPut(c.domain.lowercase()) { ArrayList() }
                    l.removeAll { it.name == c.name && it.path == c.path }
                    if (c.expiresAt > now) l.add(c)
                }
                persistCookiesLocked()
            }
        }
    }
    // Y12: the plugin HTTP client resolves and connects through PluginLanGuard (core-side
    // counterpart of the player's PlayerLanGuard): the Dns filter makes the resolution OkHttp
    // connects with the filtered one, closing the DNS-rebinding TOCTOU window between check()
    // and connect; the network interceptor covers IP-literal hosts, which OkHttp never sends
    // through Dns. directHttp/tlsHttp derive from baseHttp via newBuilder(), so they inherit
    // both. check() stays as the pre-check (clear E_PERMISSION errors); the guard is the
    // backstop that cannot be raced.
    private val baseHttp = OkHttpClient.Builder().cookieJar(jar).dns(PluginLanGuard)
        .addNetworkInterceptor(PluginLanGuard).followRedirects(false).followSslRedirects(false).build()
    private val directHttp = baseHttp.newBuilder().proxy(java.net.Proxy.NO_PROXY).build()
    private val tlsHttp by lazy { PluginTls.clientFrom(baseHttp) }
    private val tlsDirectHttp by lazy { tlsHttp.newBuilder().proxy(java.net.Proxy.NO_PROXY).build() }

    private fun httpClientFor(url: HttpUrl, direct: Boolean): OkHttpClient = when {
        PluginTls.appliesTo(url) -> if (direct) tlsDirectHttp else tlsHttp
        else -> if (direct) directHttp else baseHttp
    }

    private var requestsThisCall = 0
    private val window = ArrayDeque<Long>()
    private val html = HashMap<Int, Element>()
    private var nextNode = 1
    private val kv: JSONObject = try { JSONObject(File(dir, "storage.json").readText()) } catch (_: Exception) { JSONObject() }
    @Volatile var learnedUA: String? = null
    /** Optional interactive user-verification hook (opens visible WebView so the user can complete verification). */
    @Volatile var onVerifyRequired: ((String) -> Boolean)? = null
    /**
     * Optional hidden-WebView auto-solve hook (iOS `PluginCF.solveBlocking`): loads [url] in a hidden
     * WebView, waits for the challenge to clear (≤ 20 s), imports the allow-listed cookies into this
     * host's jar and adopts the WebView's UA. Returns true when the challenge cleared. Runs on the
     * calling IO thread (blocks, like [onVerifyRequired]).
     */
    @Volatile var onCfAutoSolve: ((String) -> Boolean)? = null
    /**
     * True when the current call (see [beginCall]) has blocked waiting for the user to finish an
     * interactive verification ([onVerifyRequired]) or a hidden-WebView auto-solve ([onCfAutoSolve]).
     * F9: an outer E_TIMEOUT that fires during such a wait is the user's slowness, not the plugin's,
     * so [PluginInstance.call] must not count it toward the auto-disable watchdog. Reset by
     * [beginCall]; only the interactive hooks set it (a plain fetch via [onCfFetch] is not a wait).
     */
    @Volatile var verificationWaitedThisCall = false
    /**
     * Optional hidden-WebView fetch hook (iOS `PluginCF.fetchBlocking`): fetches [url] through the
     * already-solved hidden WebView (same TLS/JS fingerprint that passed the challenge) and returns
     * the page text, or null. Only used for GET after a successful auto-solve.
     */
    @Volatile var onCfFetch: ((String) -> String?)? = null
    /** Optional interactive domain-consent hook when a plugin accesses an undeclared public domain (#79). */
    @Volatile var onDomainPermissionRequired: ((String) -> Boolean)? = null
    /** Test hook: request → (status, headers, body). */
    @Volatile var fixture: ((String, String) -> Triple<Int, Map<String, String>, ByteArray>?)? = null
    /** Snapshot of the most recent outgoing HTTP request headers (for verification in unit tests). */
    @Volatile internal var lastRequestHeaders: Map<String, String> = emptyMap()

    fun currentExtraDomains(): List<String> = synchronized(extraDomainsSet) { extraDomainsSet.toList() }
    fun currentMediaPolicy(): DomainPolicy = mediaPolicy

    fun addExtraDomain(rule: String): Boolean {
        val parsed = DomainRule.parse(rule) ?: return false
        synchronized(extraDomainsSet) {
            if (extraDomainsSet.add(parsed.text)) {
                policy = DomainPolicy(manifest.httpDomains + extraDomainsSet)
                mediaPolicy = DomainPolicy(manifest.mediaDomains + manifest.httpDomains + extraDomainsSet)
            }
        }
        return true
    }

    fun ensureHttpDomainAllowed(rawHost: String, skipDns: Boolean = fixture != null): Boolean {
        val host = rawHost.lowercase().trim()
        if (host.isEmpty() || NetGuard.isIPLiteral(host)) return false
        if (policy.allows(host)) return true
        if (DomainRule.parse(host)?.wildcard != false) return false
        if (!skipDns && NetGuard.resolvesToBlocked(host)) return false
        val handler = onDomainPermissionRequired ?: return false
        return handler(host) && policy.allows(host)
    }

    fun allowsMedia(rawHost: String, promptIfBlocked: Boolean = true, skipDns: Boolean = fixture != null): Boolean {
        val host = rawHost.lowercase().trim()
        if (host.isEmpty() || NetGuard.isIPLiteral(host)) return false
        if (mediaPolicy.allows(host)) return true
        if (!promptIfBlocked) return false
        if (DomainRule.parse(host)?.wildcard != false) return false
        if (!skipDns && NetGuard.resolvesToBlocked(host)) return false
        val handler = onDomainPermissionRequired ?: return false
        return handler(host) && mediaPolicy.allows(host)
    }

    init {
        loadPersistedCookies()
    }

    private fun loadPersistedCookies() {
        val text = runCatching { cookiesFile.takeIf { it.isFile }?.readText() }.getOrNull() ?: return
        val arr = runCatching { JSONArray(text) }.getOrNull() ?: return
        val now = System.currentTimeMillis()
        synchronized(cookies) {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val name = o.optString("name"); if (name.isEmpty()) continue
                val value = o.optString("value")
                val domain = o.optString("domain"); if (domain.isEmpty()) continue
                val path = o.optString("path", "/").ifEmpty { "/" }
                val exp = o.optLong("expiresMs", now + 30L * 24 * 3600_000L)
                if (exp <= now) continue
                val b = Cookie.Builder().name(name).value(value).path(path).expiresAt(exp)
                if (o.optBoolean("hostOnly", false)) b.hostOnlyDomain(domain.trimStart('.')) else b.domain(domain.trimStart('.'))
                if (o.optBoolean("secure", false)) b.secure()
                if (o.optBoolean("httpOnly", false)) b.httpOnly()
                val built = runCatching { b.build() }.getOrNull() ?: continue
                cookies.getOrPut(built.domain.lowercase()) { ArrayList() }.add(built)
            }
        }
    }

    private fun persistCookiesLocked() {
        val now = System.currentTimeMillis()
        val arr = JSONArray()
        for (list in cookies.values) {
            for (c in list) {
                if (c.expiresAt <= now) continue
                if (!manifest.login && !c.persistent) continue
                val exp = if (c.persistent) c.expiresAt else (now + 30L * 24 * 3600_000L)
                arr.put(JSONObject()
                    .put("name", c.name)
                    .put("value", c.value)
                    .put("domain", c.domain)
                    .put("path", c.path)
                    .put("secure", c.secure)
                    .put("httpOnly", c.httpOnly)
                    .put("hostOnly", c.hostOnly)
                    .put("expiresMs", exp))
            }
        }
        runCatching {
            dir.mkdirs()
            if (arr.length() == 0) cookiesFile.delete() else cookiesFile.writeText(arr.toString())
        }
    }

    fun clearCookies() {
        synchronized(cookies) {
            cookies.clear()
            runCatching { cookiesFile.delete() }
        }
    }

    fun cookiesForUrl(urlStr: String): List<Cookie> {
        val url = urlStr.toHttpUrlOrNull() ?: return emptyList()
        return jar.loadForRequest(url)
    }

    fun exportCookiesJson(): JSONArray {
        val now = System.currentTimeMillis()
        val arr = JSONArray()
        synchronized(cookies) {
            for (list in cookies.values) {
                for (c in list) {
                    if (c.expiresAt <= now) continue
                    arr.put(JSONObject()
                        .put("name", c.name)
                        .put("value", c.value)
                        .put("domain", c.domain)
                        .put("path", c.path)
                        .put("secure", c.secure)
                        .put("expiresMs", c.expiresAt))
                }
            }
        }
        return arr
    }

    fun importCookiesJson(arr: JSONArray) {
        val now = System.currentTimeMillis()
        synchronized(cookies) {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val name = o.optString("name"); if (name.isEmpty()) continue
                val value = o.optString("value")
                val domain = o.optString("domain"); if (domain.isEmpty()) continue
                val exp = o.optLong("expiresMs", now + 30L * 24 * 3600_000L)
                if (exp <= now) continue
                val b = Cookie.Builder().name(name).value(value).domain(domain.trimStart('.'))
                    .path(o.optString("path", "/").ifEmpty { "/" }).expiresAt(exp)
                if (o.optBoolean("secure", false)) b.secure()
                val built = runCatching { b.build() }.getOrNull() ?: continue
                val l = cookies.getOrPut(built.domain.lowercase()) { ArrayList() }
                l.removeAll { it.name == built.name && it.path == built.path }
                l.add(built)
            }
            persistCookiesLocked()
        }
    }

    /** Import cookies (e.g. from Android WebView CookieManager) into this plugin's jar after user verification/login. */
    fun importCookies(urlStr: String, rawCookieHeader: String) {
        val url = urlStr.toHttpUrlOrNull() ?: return
        if (rawCookieHeader.isBlank()) return
        val parsed = rawCookieHeader.split(';').mapNotNull { part ->
            val trimmed = part.trim()
            val eq = trimmed.indexOf('=')
            if (eq <= 0) return@mapNotNull null
            val name = trimmed.substring(0, eq).trim()
            val value = trimmed.substring(eq + 1).trim()
            if (name.isEmpty()) return@mapNotNull null
            // 只通过 cookieShare 白名单跨域，私有 Cookie 不得随父域名扩散
            runCatching {
                Cookie.Builder()
                    .name(name)
                    .value(value)
                    .hostOnlyDomain(url.host)
                    .path("/")
                    .expiresAt(System.currentTimeMillis() + 30L * 24 * 60 * 60_000L)
                    .build()
            }.getOrNull()
        }
        if (parsed.isNotEmpty()) jar.saveFromResponse(url, parsed)
    }

    fun beginCall() { requestsThisCall = 0; verificationWaitedThisCall = false }
    fun endCall() { synchronized(html) { html.clear(); nextNode = 1 } }

    private fun perm(m: String) = PluginException("E_PERMISSION", m)

    fun check(u: String, promptIfBlocked: Boolean = true): HttpUrl {
        val url = u.toHttpUrlOrNull() ?: throw perm("地址无效")
        if (url.scheme != "https" && url.scheme != "http") throw perm("只允许 http/https：${u.take(80)}")
        if(url.username.isNotEmpty()||url.password.isNotEmpty())throw perm("网址不可携带凭证")
        val host = url.host.lowercase()
        if (NetGuard.isIPLiteral(host)) throw perm("不允许直接访问 IP：$host")
        if (url.port != 443 && url.port != 80) throw perm("不允许非标准端口：$host:${url.port}")
        if (!policy.allows(host)) {
            if (!promptIfBlocked || !ensureHttpDomainAllowed(host)) {
                throw perm("域名未授权：$host")
            }
        }
        if (fixture == null && NetGuard.resolvesToBlocked(host)) throw perm("$host 解析到本机/内网地址，已拦截")
        return url
    }
    fun allowed(u: String) = try { check(u, promptIfBlocked = false); true } catch (_: Exception) { false }

    /** Pure allow-list check without DNS resolution or prompts (for main-thread WebView guards). */
    fun allowsDomain(host: String): Boolean = policy.allows(host.lowercase().trim())

    private fun rateLimit() {
        val deadline = System.currentTimeMillis() + if (fixture == null) 15_000L else 0L
        while (true) {
            var waitMs = 0L
            synchronized(window) {
                val now = System.currentTimeMillis()
                while (window.isNotEmpty() && now - window.first() > 60_000) window.removeFirst()
                if (window.size < PER_MINUTE) {
                    window.addLast(now)
                    return
                }
                waitMs = (60_000L - (now - window.first())).coerceAtLeast(50L)
            }
            if (System.currentTimeMillis() + minOf(waitMs, 250L) > deadline) {
                throw PluginException("E_RATE_LIMIT", "每分钟最多 $PER_MINUTE 个请求")
            }
            try {
                Thread.sleep(minOf(waitMs, 250L))
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw PluginException("E_NETWORK", "请求已取消")
            }
        }
    }

    private fun secretsIn(s: String): String {
        if (!s.contains("@@secret:")) return s
        var r = s
        for (st in manifest.settings) if (st.type == "secret") r = r.replace("@@secret:${st.key}@@", secrets(st.key) ?: "")
        return r
    }

    fun handle(name: String, argsJSON: String): String? {
        val a = try { JSONTokener(argsJSON).nextValue() as? JSONObject } catch (_: Exception) { null } ?: JSONObject()
        fun str(k: String) = if (a.has(k) && !a.isNull(k)) a.get(k).toString() else ""
        fun out(v: Any?): String = when (v) {
            null -> "null"; is String -> JSONObject.quote(v); is Boolean, is Number -> v.toString()
            is JSONObject, is JSONArray -> v.toString()
            is Map<*, *> -> JSONObject(v).toString(); is List<*> -> JSONArray(v).toString()
            else -> JSONObject.quote(v.toString())
        }
        if (name.startsWith("file.") || name.startsWith("stream.") || name.startsWith("web.") || name.startsWith("tool.")) {
            return out(callToolHost(name, a))
        }
        return when (name) {
            "host.version" -> out(JSONObject().put("app", PluginManifest.APP_VERSION).put("spec", "idj1"))
            "host.has" -> out(str("cap").let { cap -> cap in setOf("http", "http.direct", "http.cookies", "cookie", "cookieShare", "html", "crypto.hash", "crypto.hmac", "crypto.aes", "crypto.rsa", "codec", "m3u8", "storage", "settings", "url", "rss", "files", "streams", "web") || cap.startsWith("component.") })
            "http.request" -> out(httpRequest(a))
            "http.allowed" -> out(allowed(str("url")))
            "cookie.get" -> out(cookieGet(a))
            "cookie.set" -> { cookieSet(a); null }
            "html.parse" -> out(htmlParse(str("text"), str("base")))
            "html.select" -> out(JSONArray(htmlSelect(a.optInt("id"), str("q"), a.optBoolean("first"))))
            "html.text" -> out(node(a.optInt("id")).text())
            "html.html" -> out(node(a.optInt("id")).html())
            "html.outer" -> out(node(a.optInt("id")).outerHtml())
            "html.attr" -> out(node(a.optInt("id")).let { n -> val k = str("k"); if (k.startsWith("abs:")) n.absUrl(k.removePrefix("abs:")) else n.attr(k) })
            "url.resolve" -> out(try { URI(str("base")).resolve(str("rel").replace(" ", "%20")).toString() } catch (_: Exception) { str("rel") })
            "crypto.hash" -> out(enc(hash(str("alg"), dec(str("data"), a.optString("in", "utf8"))), a.optString("out", "hex")))
            "crypto.hmac" -> out(enc(hmac(str("alg"), dec(str("key"), a.optString("keyEncoding", "utf8")), dec(str("data"), a.optString("in", "utf8"))), a.optString("out", "hex")))
            "crypto.aes" -> {
                val e = str("op") == "encrypt"; val kenc = a.optString("keyEncoding", "utf8")
                val iv = if (a.has("iv") && !a.isNull("iv")) dec(str("iv"), a.optString("ivEncoding", kenc)) else null
                val aadRaw = if (a.has("aad") && !a.isNull("aad")) str("aad") else ""
                val aad = if (aadRaw.isNotEmpty()) dec(aadRaw, a.optString("aadEncoding", kenc)) else null
                val data = dec(str("data"), a.optString("in", if (e) "utf8" else "base64"))
                out(enc(aes(e, a.optString("mode", "cbc"), dec(str("key"), kenc), iv, data, a.optString("padding", "pkcs7") != "none", aad), a.optString("out", if (e) "base64" else "utf8")))
            }
            "crypto.rsa" -> {
                val pk = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(pemBytes(str("publicKeyPem"))))
                val data = dec(str("data"), a.optString("in", "utf8"))
                if (str("op") == "verify") {
                    val alg = when (a.optString("hash", "sha256")) { "sha1" -> "SHA1withRSA"; "sha512" -> "SHA512withRSA"; else -> "SHA256withRSA" }
                    val s = java.security.Signature.getInstance(alg); s.initVerify(pk); s.update(data)
                    out(s.verify(dec(str("signature"), "base64")))
                } else {
                    val c = Cipher.getInstance(if (str("padding") == "oaep") "RSA/ECB/OAEPWithSHA-1AndMGF1Padding" else "RSA/ECB/PKCS1Padding")
                    c.init(Cipher.ENCRYPT_MODE, pk); out(enc(c.doFinal(data), a.optString("out", "base64")))
                }
            }
            "crypto.random" -> out(ByteArray(a.optInt("n", 16).coerceIn(1, 1024)).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) })
            "codec.convert" -> out(enc(dec(str("data"), a.optString("from", "utf8")), a.optString("to", "hex")))
            "codec.gunzip" -> out(String(gunzip(dec(str("data"), "base64")), Charsets.UTF_8))
            "codec.unpack" -> out(JSUnpacker.unpack(str("js")) ?: "")
            "m3u8.parse" -> out(m3u8(str("text"), str("base")))
            "rss.parse" -> out(rssParse(a))
            "storage.get" -> { needStorage(); out(synchronized(kv) { kv.opt(str("k")) }) }
            "storage.set", "storage.remove" -> {
                needStorage()
                synchronized(kv) {
                    val k = str("k"); val prev = kv.opt(k)
                    if (name == "storage.remove" || !a.has("v") || a.isNull("v")) kv.remove(k) else kv.put(k, a.get("v"))
                    val data = kv.toString()
                    if (data.toByteArray().size > STORAGE_LIMIT) { if (prev == null) kv.remove(k) else kv.put(k, prev); throw PluginException("E_STORAGE_FULL", "插件存储超过 1MB") }
                    dir.mkdirs(); File(dir, "storage.json").writeText(data)
                }
                null
            }
            "settings.all" -> {
                val o = JSONObject(); settings.forEach { (k, v) -> o.put(k, v) }
                for (s in manifest.settings) { if (s.type == "secret") o.put(s.key, "@@secret:${s.key}@@"); if (!o.has(s.key)) o.put(s.key, s.default ?: "") }
                out(o)
            }
            "log" -> { log("📝 " + str("m").take(500)); null }
            else -> throw PluginException("E_UNSUPPORTED", "未知的宿主能力 $name")
        }
    }

    private fun callToolHost(name: String, args: JSONObject): Any? {
        val allowed = when {
            name.startsWith("file.") -> if (name == "file.write") manifest.files && manifest.downloads else manifest.files
            name.startsWith("stream.") -> manifest.streams
            name.startsWith("web.") -> manifest.web
            else -> manifest.type == PluginType.tool
        }
        if (!allowed) throw PluginException("E_PERMISSION", "manifest 没有声明 $name 所需权限")
        val bridge = toolCapabilityBridge ?: throw PluginException("E_UNSUPPORTED", "当前平台未实现 $name")
        return bridge.invoke(manifest, name, args)
    }

    private fun rssParse(args: JSONObject): JSONObject {
        val feed = app.iduanju.core.rss.RssFeedParser.parse(args.optString("text"), args.optString("sourceUrl"))
        val articles = JSONArray()
        feed.articles.forEach { article ->
            articles.put(JSONObject()
                .put("id", article.id).put("title", article.title).put("link", article.link)
                .put("author", article.author).put("publishedAtMs", article.publishedAtMs)
                .put("updatedAtMs", article.updatedAtMs).put("summary", article.summary)
                .put("content", article.content).put("cover", article.cover)
                .put("read", article.read).put("starred", article.starred).put("readLater", article.readLater)
                .put("tags", JSONArray(article.tags)))
        }
        return JSONObject().put("title", feed.title).put("siteUrl", feed.siteUrl)
            .put("icon", feed.icon).put("articles", articles)
    }

    private fun needStorage() { if (!manifest.storage) throw PluginException("E_PERMISSION", "manifest 没有声明 permissions.storage") }
    private fun needLogin() { if (!manifest.login) throw PluginException("E_PERMISSION", "manifest 没有声明 permissions.login") }

    private fun sanitizeCookieMap(obj: JSONObject?): Map<String, String> {
        if (obj == null || obj.length() == 0) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (k in obj.keys()) {
            val name = k.trim()
            if (name.isEmpty() || name.length > 128 || name.any { it == ';' || it == '=' || it == '\r' || it == '\n' || it.isWhitespace() }) continue
            val raw = if (obj.isNull(k)) "" else secretsIn(obj.get(k).toString())
            val valStr = raw.replace("\r", "").replace("\n", "")
            if (valStr.length > 4096 || valStr.contains(';')) continue
            out[name] = valStr
        }
        return out
    }

    private fun cookieGet(a: JSONObject): Any? {
        needLogin()
        val url = check(secretsIn(a.optString("url")))
        val cs = jar.loadForRequest(url)
        val name = a.optString("name").trim()
        if (name.isNotEmpty()) {
            return cs.firstOrNull { it.name == name }?.value
        }
        val map = JSONObject()
        for (c in cs) {
            if (!map.has(c.name)) map.put(c.name, c.value)
        }
        return map
    }

    private fun cookieSet(a: JSONObject) {
        needLogin()
        val url = check(secretsIn(a.optString("url")))
        val name = a.optString("name").trim()
        if (name.isEmpty() || name.length > 128 || name.any { it == ';' || it == '=' || it == '\r' || it == '\n' || it.isWhitespace() }) {
            throw PluginException("E_PARSE", "Cookie 名称不合法")
        }
        val valStr = secretsIn(a.optString("value")).replace("\r", "").replace("\n", "")
        if (valStr.length > 4096 || valStr.contains(';')) {
            throw PluginException("E_PARSE", "Cookie 值不合法")
        }
        val built = runCatching {
            Cookie.Builder()
                .name(name)
                .value(valStr)
                .domain(url.host)
                .path("/")
                .expiresAt(System.currentTimeMillis() + 30L * 24 * 60 * 60_000L)
                .build()
        }.getOrNull() ?: throw PluginException("E_PARSE", "Cookie 格式不合法")
        jar.saveFromResponse(url, listOf(built))
    }

    // ---- http ----
    private fun httpRequest(a: JSONObject): JSONObject {
        if (++requestsThisCall > MAX_REQUESTS_PER_CALL) throw PluginException("E_RATE_LIMIT", "单次调用最多 $MAX_REQUESTS_PER_CALL 个请求")
        var url = check(secretsIn(a.optString("url")))
        val method = a.optString("method", "GET").uppercase()
        val headers = LinkedHashMap<String, String>()
        headers["User-Agent"] = learnedUA ?: DEFAULT_UA
        headers["Accept-Language"] = "zh-CN,zh;q=0.9,en;q=0.7"
        a.optJSONObject("headers")?.let { h -> for (k in h.keys()) headers[k] = secretsIn(h.get(k).toString()) }
        headers.keys.filter { it.lowercase() in FORBIDDEN_HEADERS }.forEach { headers.remove(it) }
        var body: ByteArray? = null; var ctype: String? = headers.entries.firstOrNull { it.key.equals("content-type", true) }?.value
        if (a.has("body") && !a.isNull("body")) {
            val b = a.get("body")
            when (a.optString("bodyType", if (b is String) "text" else "json")) {
                "json" -> { body = b.toString().toByteArray(); if (ctype == null) ctype = "application/json" }
                "form" -> {
                    val o = b as? JSONObject ?: JSONObject()
                    body = o.keys().asSequence().sorted().joinToString("&") { k -> enc(k) + "=" + enc(secretsIn(o.get(k).toString())) }.toByteArray()
                    if (ctype == null) ctype = "application/x-www-form-urlencoded"
                }
                "base64" -> body = dec(b.toString(), "base64")
                else -> body = secretsIn(b.toString()).toByteArray()
            }
        }
        // F10: the outer PluginInstance.call budget is 30 s, so an inner OkHttp timeout above
        // 30 s could never be reached (the outer E_TIMEOUT fires first and counts toward the
        // watchdog). Cap here to match the outer budget; iOS keeps 60 s only because its script
        // timeout excludes host calls (STV/Plugins/PluginRuntime.swift:459).
        val timeout = (a.optInt("timeout", 20_000) / 1000L).coerceIn(1, 30)
        val follow = a.optString("redirect", "follow") != "manual"
        val direct = if (a.has("direct") && !a.isNull("direct")) a.optBoolean("direct", false) else manifest.prefersDirect
        val extraCookies = sanitizeCookieMap(a.optJSONObject("cookies"))
        val respType = a.optString("responseType", "text")
        val cfMode = a.optString("cloudflare", "auto").trim().lowercase()
        var hops = 0; var m = method; var bd = body
        // Cloudflare retry chain (U13 + v1.0.36 interactive verify fallback):
        // hidden-WebView auto-solve -> retry once -> (GET) fetch through the solved WebView ->
        // interactive user verification -> retry once -> E_CF_REQUIRED.
        var cfAutoSolved = false; var cfSolvedOk = false; var cfFetched = false; var cfInteractiveTried = false
        if (extraCookies.isNotEmpty()) pendingExtraCookies.set(extraCookies)
        try {
        while (true) {
            rateLimit()
            val start = System.currentTimeMillis()
            lastRequestHeaders = LinkedHashMap(headers)
            val (status, hdrs, data) = fixture?.invoke(m, url.toString()) ?: run {
                val rb = Request.Builder().url(url)
                headers.forEach { (k, v) -> rb.header(k, v) }
                if (bd != null || m == "POST" || m == "PUT" || m == "PATCH") rb.method(m, (bd ?: ByteArray(0)).toRequestBody(ctype?.toMediaTypeOrNull())) else rb.method(m, null)
                try {
                    val client = httpClientFor(url, direct).newBuilder().callTimeout(timeout, TimeUnit.SECONDS).build()
                    client.newCall(rb.build()).execute().use { r ->
                        val bytes = r.body?.byteStream()?.use { s -> readCapped(s, MAX_BODY + 1) } ?: ByteArray(0)
                        if (bytes.size > MAX_BODY) throw PluginException("E_NETWORK", "响应超过 20MB")
                        Triple(r.code, r.headers.toMultimap().mapKeys { it.key.lowercase() }.mapValues { it.value.joinToString(", ") }, bytes)
                    }
                } catch (e: PluginException) { throw e } catch (e: java.io.InterruptedIOException) {
                    log("✕ $m ${url.host}${url.encodedPath} · 超时"); throw PluginException("E_TIMEOUT", "${url.host}：${e.message}")
                } catch (e: Exception) { log("✕ $m ${url.host}${url.encodedPath} · ${e.message}"); throw PluginException("E_NETWORK", "${url.host}：${e.message}") }
            }
            log("$status $m ${url.host}${url.encodedPath} · ${data.size}B · ${System.currentTimeMillis() - start}ms")
            val loc = hdrs["location"]
            if (follow && status in 300..399 && loc != null && hops < 10) {
                val next = url.resolve(loc) ?: throw PluginException("E_NETWORK", "跳转地址无效")
                try { check(next.toString()) } catch (e: PluginException) { log("✕ 跳转被拦截 ${url.host} → ${next.host}"); throw PluginException("E_PERMISSION", "跳转到未授权地址：${next.host}") }
                url = next; hops++
                if (status == 303 || ((status == 301 || status == 302) && m == "POST")) { m = "GET"; bd = null }
                continue
            }
            val text = if (respType != "base64") decodeText(data, hdrs["content-type"]) else null
            if (text != null && cfMode != "off" && CFDetect.isChallenge(status, { k -> hdrs[k.lowercase()] }, text)) {
                if (!manifest.cloudflare) {
                    val handler = onVerifyRequired
                    if (!cfInteractiveTried && handler != null) {
                        cfInteractiveTried = true
                        log("⚠ ${url.host} 触发站点验证，等待用户完成验证")
                        verificationWaitedThisCall = true // F9: this wait is the user's, not the plugin's
                        if (handler(url.toString())) {
                            headers.keys.removeAll { it.equals("user-agent", ignoreCase = true) }
                            headers["User-Agent"] = learnedUA ?: DEFAULT_UA
                            continue
                        }
                        throw PluginException("E_CF_REQUIRED", "已取消站点验证（$url）")
                    }
                    log("⚠ ${url.host} 返回 Cloudflare 验证页（插件未申请 cloudflare 权限）")
                    // Fall through: the challenge page is returned as-is when no interactive verifier is wired.
                } else {
                    var retry = false
                    if (!cfAutoSolved) {
                        cfAutoSolved = true
                        val solver = onCfAutoSolve
                        if (solver != null) {
                            log("☁︎ ${url.host} 需要 Cloudflare 验证，后台验证中…")
                            verificationWaitedThisCall = true // F9: see onVerifyRequired above
                            if (solver(url.toString())) {
                                cfSolvedOk = true
                                headers.keys.removeAll { it.equals("user-agent", ignoreCase = true) }
                                headers["User-Agent"] = learnedUA ?: DEFAULT_UA
                                retry = true
                            }
                        }
                    } else if (cfSolvedOk && !cfFetched && m == "GET") {
                        cfFetched = true
                        val page = onCfFetch?.invoke(url.toString())
                        if (page != null) {
                            log("☁︎ App 请求仍被拦，改用验证浏览器取页面")
                            return JSONObject().put("status", 200).put("url", url.toString())
                                .put("headers", JSONObject()).put("body", page)
                        }
                    }
                    if (retry) continue
                    if (!cfInteractiveTried) {
                        cfInteractiveTried = true
                        val handler = onVerifyRequired
                        if (handler != null) {
                            log("⚠ ${url.host} 触发站点验证，等待用户完成验证")
                            verificationWaitedThisCall = true // F9: this wait is the user's, not the plugin's
                            if (handler(url.toString())) {
                                headers.keys.removeAll { it.equals("user-agent", ignoreCase = true) }
                                headers["User-Agent"] = learnedUA ?: DEFAULT_UA
                                continue
                            }
                            throw PluginException("E_CF_REQUIRED", "已取消站点验证")
                        }
                    }
                    throw PluginException("E_CF_REQUIRED", url.toString())
                }
            }
            val o = JSONObject().put("status", status).put("url", url.toString()).put("headers", JSONObject(hdrs))
            o.put("body", when {
                text == null -> Base64Codec.encode(data)
                // F12: invalid JSON is a parse failure, not an empty result. Returning null here
                // made a 200 + HTML error page look like a successful empty response.
                // NOTE: JSONTokener.nextValue() alone is NOT a validity check — it is lenient and
                // parses any bare token (e.g. an HTML page) as a plain String instead of throwing.
                // So also require the body to start with a real JSON value and to be fully consumed.
                respType == "json" -> parseJsonBody(text)
                else -> text
            })
            return o
        }
        } finally {
            pendingExtraCookies.remove()
        }
    }

    /**
     * F12: strict JSON body parse for `responseType: "json"`. [JSONTokener.nextValue] alone is
     * lenient (a bare token such as an HTML error page parses as a String instead of throwing),
     * so require the body to start with a real JSON value (`{`, `[`, `"`, digit, `-`, `true`,
     * `false`, `null`) and to be fully consumed; anything else is E_PARSE, never a null body.
     */
    private fun parseJsonBody(text: String): Any? {
        try {
            val first = text.trimStart().firstOrNull()
            if (first == null || first !in "{[\"0123456789-tfn") {
                throw PluginException("E_PARSE", "响应不是合法 JSON")
            }
            val tokener = JSONTokener(text)
            val value = tokener.nextValue()
            if (tokener.nextClean() != '\u0000') throw PluginException("E_PARSE", "响应不是合法 JSON")
            return value
        } catch (e: PluginException) {
            throw e
        } catch (_: Exception) {
            throw PluginException("E_PARSE", "响应不是合法 JSON")
        }
    }

    private fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8").replace("+", "%20").replace("%7E", "~")

    // ---- html (jsoup; node handles valid for one call) ----
    private fun register(e: Element): Int = synchronized(html) {
        if (html.size >= MAX_NODES) throw PluginException("E_MEMORY", "节点太多")
        val i = nextNode++; html[i] = e; i
    }
    private fun node(i: Int): Element = synchronized(html) { html[i] } ?: throw PluginException("E_INTERNAL", "节点已失效")
    private fun htmlParse(text: String, base: String): Int {
        // Y10: bound the input before Jsoup builds the DOM (MAX_NODES only caps registration,
        // which happens after the parse has already peaked).
        if (text.length > MAX_HTML_TEXT_CHARS) throw PluginException("E_MEMORY", "HTML 文本过大（${text.length} 字符，超过 ${MAX_HTML_TEXT_CHARS / 1024 / 1024}MB）")
        return register(Jsoup.parse(text, base))
    }
    private fun htmlSelect(i: Int, q: String, first: Boolean): List<Int> {
        val n = node(i)
        val r = try { if (first) listOfNotNull(n.selectFirst(q)) else n.select(q).toList() } catch (e: Exception) { throw PluginException("E_PARSE", "选择器不合法：$q") }
        return r.map { register(it) }
    }

    companion object {
        const val DEFAULT_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
        const val MAX_REQUESTS_PER_CALL = 60
        const val PER_MINUTE = 360
        const val MAX_BODY = 20 * 1024 * 1024
        const val STORAGE_LIMIT = 1 shl 20
        const val MAX_NODES = 300_000
        /**
         * Y10: cap on the text passed to `html.parse` (chars). Chosen over lowering MAX_NODES:
         * the node cap only limits registration into the `html` map, after Jsoup has already
         * built the full DOM — a 50 MB page would peak during `Jsoup.parse` itself, before any
         * node is registered. The text cap bounds the parse input directly (8 MB chars ≈ a DOM
         * in the tens of MB); MAX_NODES stays as the separate registry cap. Over the cap throws
         * E_MEMORY, counted toward the 3-strike auto-disable.
         */
        const val MAX_HTML_TEXT_CHARS = 8 * 1024 * 1024
        val FORBIDDEN_HEADERS = setOf("cookie", "cookie2", "host", "proxy-authorization", "connection",
            "content-length", "transfer-encoding", "te", "upgrade", "proxy-connection", "keep-alive")

        @Volatile var toolCapabilityBridge: ((PluginManifest, String, JSONObject) -> Any?)? = null
        fun fail(m: String) = PluginException("E_INTERNAL", m)

        /**
         * iOS PluginCrypto.gunzip (STV/Plugins/PluginCrypto.swift:162-178): gzip (`1f 8b`, incl. optional
         * FEXTRA/FNAME/FCOMMENT/FHCRC fields, handled by [GZIPInputStream]) or a zlib stream (`0x78…`,
         * decoded with [InflaterInputStream]). Anything else, or corrupt input, fails like iOS ("解压失败").
         */
        fun gunzip(bytes: ByteArray): ByteArray {
            val input = ByteArrayInputStream(bytes)
            return try {
                val stream = when {
                    bytes.size > 2 && bytes[0] == 0x1f.toByte() && bytes[1] == 0x8b.toByte() ->
                        GZIPInputStream(input)
                    bytes.size > 2 && bytes[0] == 0x78.toByte() ->
                        InflaterInputStream(input)
                    else -> throw fail("解压失败：不是 gzip / zlib 流")
                }
                // Zip bomb guard: same 20 MB cap as HTTP response bodies (MAX_BODY).
                // readCapped stops after MAX_BODY + 1 bytes, so at most ~20 MB is ever
                // allocated even when a tiny compressed input expands to GBs.
                val out = readCapped(stream, MAX_BODY + 1)
                if (out.size > MAX_BODY) throw PluginException("E_MEMORY", "解压结果超过 20MB")
                out
            } catch (e: PluginException) {
                throw e
            } catch (_: Exception) {
                throw fail("解压失败")
            }
        }

        /** InputStream.readNBytes is API 33+; Android 11 needs this. */
        fun readCapped(s: java.io.InputStream, cap: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream(); val buf = ByteArray(64 * 1024)
            while (out.size() < cap) { val n = s.read(buf, 0, minOf(buf.size, cap - out.size())); if (n < 0) break; out.write(buf, 0, n) }
            return out.toByteArray()
        }

        fun dec(s: String, e: String?): ByteArray = when ((e ?: "utf8").lowercase()) {
            "utf8", "text" -> s.toByteArray(Charsets.UTF_8)
            "hex" -> { val h = s.lowercase(); if (h.length % 2 != 0 || h.any { it !in "0123456789abcdef" }) throw fail("hex 不合法"); ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() } }
            "base64" -> try { Base64Codec.decode(s.trim().replace('-', '+').replace('_', '/').let { it + "=".repeat((4 - it.length % 4) % 4) }) } catch (_: Exception) { throw fail("base64 不合法") }
            "latin1" -> s.toByteArray(Charsets.ISO_8859_1)
            else -> throw fail("不支持的编码 $e")
        }
        fun enc(d: ByteArray, e: String?): String = when ((e ?: "utf8").lowercase()) {
            "hex" -> d.joinToString("") { "%02x".format(it) }
            "base64" -> Base64Codec.encode(d)
            "utf8", "text" -> String(d, Charsets.UTF_8)
            "latin1" -> String(d, Charsets.ISO_8859_1)
            else -> throw fail("不支持的编码 $e")
        }
        fun hash(alg: String, d: ByteArray): ByteArray = MessageDigest.getInstance(when (alg.lowercase()) {
            "md5" -> "MD5"; "sha1" -> "SHA-1"; "sha256" -> "SHA-256"; "sha384" -> "SHA-384"; "sha512" -> "SHA-512"; else -> throw fail("不支持的哈希 $alg")
        }).digest(d)
        fun hmac(alg: String, key: ByteArray, d: ByteArray): ByteArray {
            val n = when (alg.lowercase()) { "md5" -> "HmacMD5"; "sha1" -> "HmacSHA1"; "sha256" -> "HmacSHA256"; "sha512" -> "HmacSHA512"; else -> throw fail("不支持的 HMAC $alg") }
            return Mac.getInstance(n).apply { init(SecretKeySpec(key, n)) }.doFinal(d)
        }
        fun aes(encrypt: Boolean, mode: String, key: ByteArray, iv: ByteArray?, data: ByteArray, padding: Boolean, aad: ByteArray? = null): ByteArray {
            if (key.size !in setOf(16, 24, 32)) throw fail("AES key 长度必须是 16/24/32 字节")
            val op = if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE
            val k = SecretKeySpec(key, "AES")
            return try {
                when (mode.lowercase()) {
                    "gcm" -> {
                        if (iv == null) throw fail("GCM 需要 iv")
                        Cipher.getInstance("AES/GCM/NoPadding").apply {
                            init(op, k, GCMParameterSpec(128, iv))
                            if (aad != null && aad.isNotEmpty()) updateAAD(aad)
                        }.doFinal(data)
                    }
                    "ctr" -> { if (iv?.size != 16) throw fail("CTR 需要 16 字节 iv"); Cipher.getInstance("AES/CTR/NoPadding").apply { init(op, k, IvParameterSpec(iv)) }.doFinal(data) }
                    "cbc" -> { if (iv?.size != 16) throw fail("CBC 需要 16 字节 iv"); Cipher.getInstance("AES/CBC/" + if (padding) "PKCS5Padding" else "NoPadding").apply { init(op, k, IvParameterSpec(iv)) }.doFinal(data) }
                    "ecb" -> Cipher.getInstance("AES/ECB/" + if (padding) "PKCS5Padding" else "NoPadding").apply { init(op, k) }.doFinal(data)
                    else -> throw fail("不支持的 AES 模式 $mode")
                }
            } catch (e: PluginException) { throw e } catch (e: javax.crypto.IllegalBlockSizeException) { throw fail("数据长度不是 16 的倍数（检查 padding）") }
            catch (e: Exception) { throw fail("AES 失败 ${e.message}") }
        }
        fun pemBytes(pem: String): ByteArray = Base64Codec.decode(pem.lines().filter { !it.startsWith("-----") }.joinToString("").trim())

        fun decodeText(d: ByteArray, contentType: String?): String {
            val ct = (contentType ?: "").lowercase()
            val cs = when { ct.contains("gbk") || ct.contains("gb2312") || ct.contains("gb18030") -> "GB18030"; ct.contains("big5") -> "Big5"; else -> null }
            return if (cs != null) String(d, Charset.forName(cs)) else String(d, Charsets.UTF_8)
        }

        fun m3u8(text: String, base: String): JSONObject {
            fun abs(s: String) = try { if (base.isEmpty()) s else URI(base).resolve(s.replace(" ", "%20")).toString() } catch (_: Exception) { s }
            fun attrs(line: String): Map<String, String> = Regex("([A-Z0-9-]+)=(\"[^\"]*\"|[^,]*)").findAll(line).associate { it.groupValues[1] to it.groupValues[2].trim('"') }
            val variants = JSONArray(); val segments = JSONArray(); var key: JSONObject? = null
            var pv: Map<String, String>? = null; var pd: Double? = null
            for (raw in text.lines()) {
                val line = raw.trim()
                when {
                    line.startsWith("#EXT-X-STREAM-INF:") -> pv = attrs(line.drop(18))
                    line.startsWith("#EXTINF:") -> pd = line.drop(8).split(",").first().toDoubleOrNull()
                    line.startsWith("#EXT-X-KEY:") -> { val at = attrs(line.drop(11)); key = JSONObject().put("method", at["METHOD"] ?: "").put("uri", at["URI"]?.let(::abs) ?: "").put("iv", at["IV"] ?: "") }
                    !line.startsWith("#") && line.isNotEmpty() -> {
                        val v = pv
                        if (v != null) { variants.put(JSONObject().put("url", abs(line)).put("bandwidth", v["BANDWIDTH"]?.toIntOrNull() ?: 0).put("resolution", v["RESOLUTION"] ?: "").put("name", v["NAME"] ?: "")); pv = null }
                        else { segments.put(JSONObject().put("url", abs(line)).put("duration", pd ?: 0.0)); pd = null }
                    }
                }
            }
            return JSONObject().put("variants", variants).put("segments", segments).also { o -> key?.let { o.put("key", it) } }
        }
    }
}

/** Dean Edwards packer unpacker — pure string substitution, never runs remote JS (iOS JSUnpacker). */
object JSUnpacker {
    fun unpack(script: String): String? {
        val m = Regex("eval\\(function\\(p,a,c,k,e,d\\)\\{.*?\\}\\('(.*?)',\\s*(\\d+),\\s*(\\d+),\\s*'([^']*)'\\s*\\.split\\('\\|'\\)", RegexOption.DOT_MATCHES_ALL).find(script) ?: return null
        val a = m.groupValues[2].toIntOrNull() ?: return null; val c = m.groupValues[3].toIntOrNull() ?: return null
        if (a <= 1 || a > 62 || c < 0 || c > 200_000) return null
        val keys = m.groupValues[4].split("|")
        val lookup = HashMap<String, String>()
        for (i in 0 until c) { val k = toBase(i, a); lookup[k] = if (i < keys.size && keys[i].isNotEmpty()) keys[i] else k }
        return Regex("\\b(\\w+)\\b").replace(m.groupValues[1]) { lookup[it.value] ?: it.value }.replace("\\'", "'")
    }
    private fun toBase(n0: Int, base: Int): String {
        val digits = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if (n0 == 0) return "0"; var n = n0; val sb = StringBuilder()
        while (n > 0) { sb.insert(0, digits[n % base]); n /= base }
        return sb.toString()
    }
}

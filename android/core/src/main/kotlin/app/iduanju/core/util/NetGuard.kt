package app.iduanju.core.util

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/** Plugin network guard (iOS NetGuard): no IP literals, nothing resolving to loopback/private ranges. */
object NetGuard {
    @Volatile var resolverOverride: ((String) -> List<String>)? = null

    /**
     * Y11：DNS 拦截缓存改用带容量上限的 LRU（访问顺序 LinkedHashMap，超 1024 条淘汰最久未用），
     * 并在每次写入时顺带清掉已过期（> 5 分钟）条目，避免过期条目占满容量。
     * 只缓存“未拦截”结果这一行为保留：拦截结果不缓存（DNS 瞬时故障恢复后可重试，见 P6）。
     */
    internal const val CACHE_MAX_SIZE = 1024
    internal const val CACHE_TTL_MS = 300_000L
    private val cache = object : LinkedHashMap<String, Pair<Long, Boolean>>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pair<Long, Boolean>>): Boolean =
            size > CACHE_MAX_SIZE
    }

    /** 仅供测试：当前缓存条目数。 */
    internal val cacheSizeForTest: Int get() = synchronized(cache) { cache.size }

    fun isIPLiteral(host: String): Boolean {
        val h = host.trim('[', ']')
        if (Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(h)) return true
        return h.contains(':') && Regex("""^[0-9a-fA-F:.]+$""").matches(h)
    }

    fun isBlockedIP(ip: String): Boolean {
        val a = try { InetAddress.getByName(ip) } catch (_: Exception) { return true }
        return isBlockedAddress(a)
    }

    /**
     * 按已解析地址判定。拆出来是为让 isBlockedIP 的字符串解析与地址判定分离：
     * 映射分支的字节判定见 embeddedIPv4Bytes（本机 JVM 会把映射地址折叠为 Inet4Address，
     * 无法构造出映射形态的 Inet6Address，故直接对原始字节测那条逻辑）。
     */
    internal fun isBlockedAddress(a: InetAddress): Boolean {
        if (a.isLoopbackAddress || a.isSiteLocalAddress || a.isLinkLocalAddress || a.isAnyLocalAddress || a.isMulticastAddress) return true
        // IPv4 字面量（或下面还原出的内嵌 IPv4）按 IPv4 私网规则复查。
        val v4: ByteArray? = when (a) {
            is Inet4Address -> a.address
            is Inet6Address -> embeddedIPv4Bytes(a.address)
            else -> null
        }
        if (v4 != null) {
            val b = v4.map { it.toInt() and 0xff }
            if (b[0] == 127 || b[0] == 10 || (b[0] == 172 && b[1] in 16..31) || (b[0] == 192 && b[1] == 168)) return true // loopback / 私网
            if (b[0] == 169 && b[1] == 254) return true // link-local
            if (b[0] in 224..239) return true // multicast
            if (b[0] in 240..255) return true // 240.0.0.0/4 保留段 + 255.255.255.255 有限广播（Y15）
            if (b[0] == 100 && b[1] in 64..127) return true // CGNAT
            if (b[0] == 0) return true
            // 文档网段（RFC 5737，不可路由）：192.0.2.0/24、198.51.100.0/24、203.0.113.0/24（Y15）
            if ((b[0] == 192 && b[1] == 0 && b[2] == 2) ||
                (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
                (b[0] == 203 && b[1] == 0 && b[2] == 113)) return true
            // 198.18.0.0/15（基准测试网段，RFC 2544）有意不拦截：Clash / sing-box 等代理的
            // Fake-IP 常返回 198.18.x.x，拦截它会误伤走代理的用户；见 resolvesToBlocked 的注释（Y15）。
        }
        if (a is Inet6Address) {
            val raw = a.address
            if ((raw[0].toInt() and 0xfe) == 0xfc) return true // ULA
            // IPv6 文档网段 2001:db8::/32（RFC 3849，不可路由；Y15）
            if (raw[0] == 0x20.toByte() && raw[1] == 0x01.toByte() && raw[2] == 0x0d.toByte() && raw[3] == 0xb8.toByte()) return true
        }
        return false
    }

    /**
     * IPv4-mapped IPv6（::ffff:0:0/96，如 ::ffff:10.0.0.1）与 IPv4-compatible IPv6
     *（::/96，如 ::127.0.0.1）内嵌的 IPv4；其他 16 字节地址返回 null。
     *不拦截映射段本身：内嵌 IPv4 是公网时（如 ::ffff:8.8.8.8）仍放行，由调用方按还原结果判定。
     *按原始字节判定（不依赖 InetAddress 的归一化：本机 JVM 会把映射地址折叠为 Inet4Address，
     *而 Android 运行时可能保留 Inet6Address）。
     */
    internal fun embeddedIPv4Bytes(raw: ByteArray): ByteArray? {
        if (raw.size != 16) return null
        val mapped = raw.slice(0..9).all { it == 0.toByte() } && raw[10] == 0xff.toByte() && raw[11] == 0xff.toByte()
        val compatible = raw.slice(0..11).all { it == 0.toByte() } // :: 与 ::1 已在上层由 isAnyLocal/isLoopback 拦截
        return if (mapped || compatible) raw.copyOfRange(12, 16) else null
    }

    private fun isIPv6ULA(ip: String): Boolean {
        val a = try { InetAddress.getByName(ip) } catch (_: Exception) { return false }
        return a is Inet6Address && (a.address[0].toInt() and 0xfe) == 0xfc
    }

    fun resolvesToBlocked(host: String): Boolean {
        val h = host.lowercase()
        if (h == "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return true
        synchronized(cache) { cache[h]?.let { (t, v) -> if (!v && System.currentTimeMillis() - t < CACHE_TTL_MS) return false } }
        // DNS 查询失败（getAllByName / resolverOverride 抛错）或解析结果为空时 fail-closed：
        // 查不到 ≠ 安全，返回 true（拦截），调用方丢弃该流；不缓存，瞬时故障恢复后可重试。
        val addrs = try {
            resolverOverride?.invoke(h) ?: InetAddress.getAllByName(h).map { it.hostAddress ?: "" }
        } catch (_: Exception) {
            return true
        }
        if (addrs.isEmpty()) return true
        val hasAllowed = addrs.any { !isBlockedIP(it) }
        // Proxy Fake-IP (Clash / sing-box) often returns a 198.18.x.x IPv4 paired with an fc00::/18 IPv6;
        // do not block the whole host for the companion Fake-IPv6 when an allowed address is present.
        val blocked = addrs.any { isBlockedIP(it) && !(hasAllowed && isIPv6ULA(it)) }
        if (!blocked) {
            synchronized(cache) {
                // Y11：写入时顺带清掉已过期条目，避免过期条目占满 LRU 容量。
                val now = System.currentTimeMillis()
                cache.entries.removeIf { now - it.value.first >= CACHE_TTL_MS }
                cache[h] = now to false
            }
        }
        return blocked
    }
}

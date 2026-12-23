package app.iduanju.core.util

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException

/**
 * P3：IPv4-mapped / IPv4-compatible IPv6 字面量必须按内嵌 IPv4 拦截；
 * P6：resolvesToBlocked() 在 DNS 查询失败或解析结果为空时必须 fail-closed（拦截）。
 * 注意：本机 OpenJDK 17 会把映射字面量归一化为 Inet4Address，字符串路径的映射测试
 * 在此 JVM 上由归一化兜底；真正的 Inet6Address 映射分支用 isBlockedAddress + 构造的
 * Inet6Address 覆盖（Android 运行时 getByName 可能返回 Inet6Address）。
 */
class NetGuardMappedIpTest {

    @After fun cleanup() { NetGuard.resolverOverride = null }

    // ---- P3 前提：本机 JVM 的实际行为。
    // OpenJDK 17 把 ::ffff:127.0.0.1 归一化为 Inet4Address（报告的前提“返回 Inet6Address”
    // 在此 JVM 上不成立，isLoopbackAddress 直接拦截）；Android 运行时可能返回 Inet6Address，
    // 那条路径由下面构造 Inet6Address 的用例覆盖。
    @Test fun mappedLiteralParsesAndIsBlockedOnThisJvm() {
        val a = InetAddress.getByName("::ffff:127.0.0.1")
        assertTrue("映射字面量应可识别为 loopback 或 Inet6Address，实际为 ${a.javaClass.simpleName}", a.isLoopbackAddress || a is Inet6Address)
        assertTrue(NetGuard.isBlockedIP("::ffff:127.0.0.1"))
    }

    // ---- P3：映射分支的字节判定（本机 JVM 连 getByAddress 都会把映射地址折叠为
    // Inet4Address，无法构造出映射形态的 Inet6Address，故直接对原始字节测这条逻辑；
    // isBlockedAddress 里 Inet6Address 分支调用的正是同一函数）。
    private fun mappedBytes(vararg v4: Int): ByteArray {
        val raw = ByteArray(16)
        raw[10] = 0xff.toByte(); raw[11] = 0xff.toByte()
        v4.forEachIndexed { i, b -> raw[12 + i] = b.toByte() }
        return raw
    }

    private fun compatibleBytes(vararg v4: Int): ByteArray {
        val raw = ByteArray(16)
        v4.forEachIndexed { i, b -> raw[12 + i] = b.toByte() }
        return raw
    }

    @Test fun embeddedIPv4BytesExtractsMapped() {
        assertArrayEquals(byteArrayOf(10, 0, 0, 1), NetGuard.embeddedIPv4Bytes(mappedBytes(10, 0, 0, 1)))
        assertArrayEquals(byteArrayOf(127, 0, 0, 1), NetGuard.embeddedIPv4Bytes(mappedBytes(127, 0, 0, 1)))
        assertArrayEquals(byteArrayOf(169.toByte(), 254.toByte(), 169.toByte(), 254.toByte()), NetGuard.embeddedIPv4Bytes(mappedBytes(169, 254, 169, 254)))
        assertArrayEquals(byteArrayOf(8, 8, 8, 8), NetGuard.embeddedIPv4Bytes(mappedBytes(8, 8, 8, 8)))
        assertArrayEquals(byteArrayOf(127, 0, 0, 1), NetGuard.embeddedIPv4Bytes(compatibleBytes(127, 0, 0, 1)))
        assertArrayEquals(byteArrayOf(8, 8, 8, 8), NetGuard.embeddedIPv4Bytes(compatibleBytes(8, 8, 8, 8)))
    }

    @Test fun embeddedIPv4BytesRejectsOrdinaryV6() {
        // 普通公网 IPv6、ULA、link-local 都不是映射/兼容地址
        assertNull(NetGuard.embeddedIPv4Bytes(InetAddress.getByName("2606:4700:4700::1111").address))
        assertNull(NetGuard.embeddedIPv4Bytes(InetAddress.getByName("fd00::1").address))
        assertNull(NetGuard.embeddedIPv4Bytes(InetAddress.getByName("fe80::1").address))
        assertNull(NetGuard.embeddedIPv4Bytes(ByteArray(4) { 8 })) // 非 16 字节
    }

    // ---- P3：映射写法必须拦截（点分、十六进制、兼容形式）。
    @Test fun mappedPrivateIpv4IsBlocked() {
        assertTrue(NetGuard.isBlockedIP("::ffff:10.0.0.1"))
        assertTrue(NetGuard.isBlockedIP("::ffff:7f00:1")) // = 127.0.0.1
        assertTrue(NetGuard.isBlockedIP("::ffff:127.0.0.1"))
        assertTrue(NetGuard.isBlockedIP("::ffff:a9fe:a9fe")) // = 169.254.169.254
        assertTrue(NetGuard.isBlockedIP("::ffff:192.168.1.1"))
        assertTrue(NetGuard.isBlockedIP("::ffff:ac10:1")) // = 172.16.0.1
        assertTrue(NetGuard.isBlockedIP("::ffff:6440:1")) // = 100.64.0.1 CGNAT
        assertTrue(NetGuard.isBlockedIP("::ffff:0.0.0.0"))
        assertTrue(NetGuard.isBlockedIP("::ffff:e000:1")) // = 224.0.0.1 multicast
    }

    @Test fun compatibleIpv4IsBlocked() {
        assertTrue(NetGuard.isBlockedIP("::127.0.0.1"))
        assertTrue(NetGuard.isBlockedIP("::a00:1")) // = ::10.0.0.1
    }

    // ---- P3：映射的公网 IPv4 仍放行；纯 IPv4 已有行为不变。
    @Test fun mappedPublicIpv4IsAllowed() {
        assertFalse(NetGuard.isBlockedIP("::ffff:8.8.8.8"))
        assertFalse(NetGuard.isBlockedIP("::ffff:1.2.3.4"))
        assertFalse(NetGuard.isBlockedIP("::0808:808"))
    }

    @Test fun plainIpv4BehaviorUnchanged() {
        assertTrue(NetGuard.isBlockedIP("127.0.0.1"))
        assertTrue(NetGuard.isBlockedIP("10.0.0.1"))
        assertTrue(NetGuard.isBlockedIP("192.168.1.1"))
        assertTrue(NetGuard.isBlockedIP("169.254.169.254"))
        assertTrue(NetGuard.isBlockedIP("100.64.0.1"))
        assertFalse(NetGuard.isBlockedIP("8.8.8.8"))
        assertFalse(NetGuard.isBlockedIP("93.184.216.34"))
    }

    @Test fun plainIpv6BehaviorUnchanged() {
        assertTrue(NetGuard.isBlockedIP("::1"))
        assertTrue(NetGuard.isBlockedIP("fd00::1")) // ULA
        assertTrue(NetGuard.isBlockedIP("fe80::1")) // link-local
        assertFalse(NetGuard.isBlockedIP("2606:4700:4700::1111")) // 公网 IPv6
    }

    // ---- P6：DNS 查询失败时拦截（用 resolverOverride 模拟抛错，确定性复现）。
    @Test fun dnsFailureIsBlocked() {
        NetGuard.resolverOverride = { throw UnknownHostException("simulated DNS failure") }
        assertTrue(NetGuard.resolvesToBlocked("p3p6-dns-fail.example"))
    }

    @Test fun emptyResolutionIsBlocked() {
        NetGuard.resolverOverride = { emptyList() }
        assertTrue(NetGuard.resolvesToBlocked("p3p6-dns-empty.example"))
    }

    // ---- P6：正常可解析的公网主机名仍放行；解析到内网仍拦截。
    @Test fun resolvablePublicHostIsAllowed() {
        NetGuard.resolverOverride = { listOf("93.184.216.34") }
        assertFalse(NetGuard.resolvesToBlocked("p3p6-dns-ok.example"))
    }

    @Test fun resolvablePrivateHostIsBlocked() {
        NetGuard.resolverOverride = { listOf("10.0.0.1") }
        assertTrue(NetGuard.resolvesToBlocked("p3p6-dns-lan.example"))
    }

    @Test fun resolvableMappedPrivateHostIsBlocked() {
        NetGuard.resolverOverride = { listOf("::ffff:10.0.0.1") }
        assertTrue(NetGuard.resolvesToBlocked("p3p6-dns-mapped.example"))
    }

    // ---- Y15：240.0.0.0/4（含 255.255.255.255）与文档网段必须拦截。
    @Test fun reserved240Slash4IsBlocked() {
        assertTrue(NetGuard.isBlockedIP("240.0.0.1"))
        assertTrue(NetGuard.isBlockedIP("240.1.2.3"))
        assertTrue(NetGuard.isBlockedIP("255.255.255.255")) // 有限广播
        assertTrue(NetGuard.isBlockedIP("255.0.0.1"))
    }

    @Test fun documentationRangesAreBlocked() {
        assertTrue(NetGuard.isBlockedIP("192.0.2.1")) // TEST-NET-1
        assertTrue(NetGuard.isBlockedIP("192.0.2.200"))
        assertTrue(NetGuard.isBlockedIP("198.51.100.1")) // TEST-NET-2
        assertTrue(NetGuard.isBlockedIP("203.0.113.1")) // TEST-NET-3
        assertTrue(NetGuard.isBlockedIP("203.0.113.255"))
    }

    @Test fun documentationRangeBoundariesAreAllowed() {
        // 网段之外一格即公网，不应误伤。
        assertFalse(NetGuard.isBlockedIP("192.0.3.1"))
        assertFalse(NetGuard.isBlockedIP("198.51.101.1"))
        assertFalse(NetGuard.isBlockedIP("203.0.114.1"))
    }

    @Test fun benchmarkRange198_18IsDeliberatelyAllowed() {
        // Y15：198.18.0.0/15 有意不拦截——Clash / sing-box 的 Fake-IP 常返回 198.18.x.x，
        // 拦截会误伤走代理的用户。
        assertFalse(NetGuard.isBlockedIP("198.18.0.1"))
        assertFalse(NetGuard.isBlockedIP("198.18.10.20"))
        assertFalse(NetGuard.isBlockedIP("198.19.255.255"))
    }

    @Test fun ipv6DocumentationRangeIsBlocked() {
        assertTrue(NetGuard.isBlockedIP("2001:db8::1")) // RFC 3849
        assertTrue(NetGuard.isBlockedIP("2001:db8:85a3::8a2e:370:7334"))
        assertFalse(NetGuard.isBlockedIP("2001:db9::1")) // 网段之外
    }

    @Test fun mappedDocumentationAndReservedAreBlocked() {
        assertTrue(NetGuard.isBlockedIP("::ffff:192.0.2.1"))
        assertTrue(NetGuard.isBlockedIP("::ffff:240.0.0.1"))
        assertTrue(NetGuard.isBlockedIP("::ffff:255.255.255.255"))
        assertFalse(NetGuard.isBlockedIP("::ffff:198.18.0.1")) // 映射的 198.18 同样有意放行
    }
}

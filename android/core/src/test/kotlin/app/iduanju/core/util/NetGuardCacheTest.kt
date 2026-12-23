package app.iduanju.core.util

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Y11：NetGuard 的 DNS 拦截缓存必须有容量上限（LRU，1024 条），且只缓存“未拦截”结果。
 * 缓存是 NetGuard 单例上的全局状态，测试之间用不同的主机名隔离；断言只依赖相对变化
 * （插入前后条目数）与上限本身，不依赖其他测试留下的条目数。
 */
class NetGuardCacheTest {

    @After fun cleanup() { NetGuard.resolverOverride = null }

    @Test fun cacheIsBoundedByLru() {
        NetGuard.resolverOverride = { listOf("93.184.216.34") }
        val before = NetGuard.cacheSizeForTest
        val n = NetGuard.CACHE_MAX_SIZE + 100
        for (i in 0 until n) {
            assertFalse(NetGuard.resolvesToBlocked("y11-cache-$i.example"))
        }
        // 插入远超上限的不同域名后，缓存条目数仍被压在上限内（旧条目被 LRU 淘汰）。
        assertEquals(NetGuard.CACHE_MAX_SIZE, NetGuard.cacheSizeForTest)
        // 仍在缓存期内的域名继续命中缓存、放行。
        assertFalse(NetGuard.resolvesToBlocked("y11-cache-${n - 1}.example"))
        assertTrue(NetGuard.cacheSizeForTest <= NetGuard.CACHE_MAX_SIZE)
        assertTrue("插入后缓存不应比插入前还小", NetGuard.cacheSizeForTest >= before)
    }

    @Test fun blockedResultsAreNotCached() {
        NetGuard.resolverOverride = { listOf("10.0.0.1") }
        val before = NetGuard.cacheSizeForTest
        assertTrue(NetGuard.resolvesToBlocked("y11-blocked-a.example"))
        assertTrue(NetGuard.resolvesToBlocked("y11-blocked-b.example"))
        // 拦截结果不缓存（P6：DNS 瞬时故障恢复后可重试），条目数不变。
        assertEquals(before, NetGuard.cacheSizeForTest)
    }

    @Test fun cacheTtlIsFiveMinutes() {
        assertEquals(300_000L, NetGuard.CACHE_TTL_MS)
    }
}

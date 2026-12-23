package app.iduanju.core.plugin

import app.iduanju.core.util.Base64Codec
import org.json.JSONObject
import org.json.JSONTokener
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.GZIPOutputStream

/** U2: iOS PluginCrypto.gunzip (STV/Plugins/PluginCrypto.swift:162-178) — gzip (incl. optional
 * header fields) and zlib (`0x78…`) streams both decode through `host.codec.gunzip`. */
class PluginGunzipTest {
    private val manifestJSON = """{"schema":1,"id":"com.example.gunzip","name":"Gunzip","version":"1.0.0","author":{"name":"t"},
        "type":"video","adult":false,"minAppVersion":"1.0","entry":"main.js","permissions":{"http":["*.example.com"]},
        "capabilities":["home","detail","play"]}"""
    private val payload = "你好，插件 gzip/zlib 测试 123"

    private fun gunzipViaHost(bytes: ByteArray): String {
        val h = PluginHost(PluginManifest.decode(manifestJSON), Files.createTempDirectory("plg-gunzip").toFile())
        val raw = h.handle("codec.gunzip", JSONObject().put("data", Base64Codec.encode(bytes)).toString())
        return JSONTokener(raw!!).nextValue() as String
    }

    private fun gzip(payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(payload) }
        return out.toByteArray()
    }

    private fun zlib(payload: ByteArray, level: Int = Deflater.DEFAULT_COMPRESSION): ByteArray {
        val deflater = Deflater(level)
        deflater.setInput(payload)
        deflater.finish()
        val out = ByteArray(payload.size + 64)
        val n = deflater.deflate(out)
        deflater.end()
        return out.copyOf(n)
    }

    /** Gzip with an optional FNAME field (FLG=0x08), which GZIPInputStream must skip. */
    private fun gzipWithFileName(payload: ByteArray, name: String): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        deflater.setInput(payload)
        deflater.finish()
        val body = ByteArray(payload.size + 64)
        val n = deflater.deflate(body)
        deflater.end()
        val crc = CRC32().apply { update(payload) }
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x1f, 0x8b.toByte(), 8, 0x08, 0, 0, 0, 0, 0, 0x03))
        out.write(name.toByteArray(Charsets.UTF_8))
        out.write(0)
        out.write(body, 0, n)
        fun le32(v: Long) = byteArrayOf(
            (v and 0xff).toByte(), ((v shr 8) and 0xff).toByte(),
            ((v shr 16) and 0xff).toByte(), ((v shr 24) and 0xff).toByte(),
        )
        out.write(le32(crc.value))
        out.write(le32(payload.size.toLong()))
        return out.toByteArray()
    }

    @Test fun gzipStreamDecodes() {
        val bytes = gzip(payload.toByteArray(Charsets.UTF_8))
        assertEquals(0x1f, bytes[0].toInt() and 0xff)
        assertEquals(payload, gunzipViaHost(bytes))
    }

    @Test fun zlibStreamDecodes() {
        val bytes = zlib(payload.toByteArray(Charsets.UTF_8))
        assertEquals(0x78, bytes[0].toInt() and 0xff)
        assertEquals(payload, gunzipViaHost(bytes))
        // Best compression uses the other common zlib header (0x78 0xda).
        val best = zlib(payload.toByteArray(Charsets.UTF_8), Deflater.BEST_COMPRESSION)
        assertEquals(0x78, best[0].toInt() and 0xff)
        assertEquals(payload, gunzipViaHost(best))
    }

    @Test fun gzipWithOptionalFileNameDecodes() {
        val bytes = gzipWithFileName(payload.toByteArray(Charsets.UTF_8), "data.txt")
        assertEquals(payload, gunzipViaHost(bytes))
    }

    @Test fun nonCompressedInputFailsLikeIos() {
        try {
            gunzipViaHost("not compressed".toByteArray(Charsets.UTF_8))
            fail("expected PluginException")
        } catch (e: PluginException) {
            assertTrue(e.message!!.contains("解压失败"))
        }
    }

    /** Zip bomb guard (P1): 21 MB of zeroes gzip down to ~21 KB, but must fail with
     * E_MEMORY instead of expanding to 21 MB in memory (and GBs for a real bomb). */
    @Test fun oversizedDecompressedOutputFailsWithEMemory() {
        val bomb = gzip(ByteArray(21 * 1024 * 1024)) // all zeroes: ~21 KB compressed
        assertTrue("bomb should stay small when compressed", bomb.size < 1024 * 1024)
        try {
            gunzipViaHost(bomb)
            fail("expected PluginException")
        } catch (e: PluginException) {
            assertEquals("E_MEMORY", e.code)
            assertTrue(e.message!!.contains("20MB"))
        }
    }
}

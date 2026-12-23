package app.iduanju.core

import app.iduanju.core.cenc.CENCDecryptor
import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * P9 回归测试：截断的 senc / trun / tfhd / stsz 等 box 必须抛
 * [CENCDecryptor.Failure]（含“截断”字样），而不是原始 IndexOutOfBoundsException。
 * 构造写法与 [CENCDecryptorTest] 一致，全部经 decryptCopy 公开入口触发。
 */
class CENCBoundsTest {
    private val key = ByteArray(16) { it.toByte() }
    private val hex = key.joinToString("") { "%02x".format(it) }
    private val iv = ByteArray(8) { (it + 10).toByte() }
    private val plain = ByteArray(57) { (it * 7).toByte() }
    private fun be(n: Int) = ByteBuffer.allocate(4).putInt(n).array()
    private fun short(n: Int) = byteArrayOf((n shr 8).toByte(), n.toByte())
    private fun box(type: String, body: ByteArray) = be(body.size + 8) + type.toByteArray() + body
    private fun full(type: String, body: ByteArray, flags: Int = 0) = box(type, be(flags) + body)
    private fun crypt(data: ByteArray, iv: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/CTR/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv.copyOf(16)))
        return c.doFinal(data)
    }

    /** 断言：抛 Failure 且信息含“截断”；IndexOutOfBoundsException 会直接让测试失败。 */
    private fun assertTruncatedFailure(block: () -> Unit) {
        try {
            block()
            fail("应抛 CENCDecryptor.Failure（含“截断”）")
        } catch (e: CENCDecryptor.Failure) {
            assertTrue("错误信息应含“截断”，实际：${e.message}", e.message?.contains("截断") == true)
        }
    }

    private fun encvStsd(): ByteArray {
        val tenc = full("tenc", byteArrayOf(0, 0, 1, 8) + ByteArray(16))
        val sinf = box("sinf", box("frma", "avc1".toByteArray()) + full("schm", "cenc".toByteArray() + be(65536)) + box("schi", tenc))
        return full("stsd", be(1) + box("encv", ByteArray(78) + sinf))
    }

    private fun tkhd() = full("tkhd", ByteArray(8) + be(1) + ByteArray(68))

    /** 渐进式加密 MP4：senc 体与 stsz 体可注入截断数据；其余结构与 CENCDecryptorTest 相同。 */
    private fun progressiveFile(sencBody: ByteArray, stszBody: ByteArray? = null): ByteArray {
        val ciphertext = crypt(plain, iv)
        val stsd = encvStsd()
        val stsz = full("stsz", stszBody ?: (be(0) + be(1) + be(plain.size)))
        fun moov(offset: Int): ByteArray {
            val stbl = box("stbl", stsd + stsz +
                full("stsc", be(1) + be(1) + be(1) + be(1)) + full("stco", be(1) + be(offset)) + box("senc", sencBody))
            return box("moov", box("trak", tkhd() + box("mdia", box("minf", stbl))))
        }
        val ftyp = box("ftyp", "isom".toByteArray() + be(1))
        val headLen = ftyp.size + moov(0).size
        return ftyp + moov(headLen + 8) + box("mdat", ciphertext)
    }

    /** 分片式加密 MP4：tfhd 体/flags 与 trun 列表可注入截断数据。 */
    private fun fragmentedFile(tfhdBody: ByteArray, tfhdFlags: Int, truns: List<ByteArray>): ByteArray {
        val trak = box("trak", tkhd() + box("mdia", box("minf", box("stbl", encvStsd()))))
        val head = box("ftyp", "isom".toByteArray() + be(1)) + box("moov", trak)
        val traf = box("traf", full("tfhd", tfhdBody, tfhdFlags) + truns.fold(byteArrayOf()) { acc, t -> acc + t })
        return head + box("moof", traf) + box("mdat", ByteArray(64))
    }

    @Test fun sencIvTruncated() {
        // senc 声明 1 个样本，但 IV 只给了 2 字节（ivSize=8）：修前 copyOfRange 抛原始越界异常
        val sencBody = be(0) + be(1) + byteArrayOf(1, 2)
        assertTruncatedFailure { CENCDecryptor.decryptCopy(progressiveFile(sencBody), hex) }
    }

    @Test fun sencCountExceedsData() {
        // senc 声明 2 个样本，但只给了 1 个样本的 IV：第二个样本读取时越界
        val sencBody = be(0) + be(2) + iv
        assertTruncatedFailure { CENCDecryptor.decryptCopy(progressiveFile(sencBody), hex) }
    }

    @Test fun sencSubsampleTruncated() {
        // 子样本模式：声明 2 个子样本条目，但只给了 1 条（6 字节）的记录
        val sencBody = be(2) + be(1) + iv + short(2) + short(5) + be(17)
        assertTruncatedFailure { CENCDecryptor.decryptCopy(progressiveFile(sencBody), hex) }
    }

    @Test fun sencSubsampleCountHeaderTruncated() {
        // 子样本模式：IV 之后连子样本数（2 字节）都不够
        val sencBody = be(2) + be(1) + iv + byteArrayOf(0)
        assertTruncatedFailure { CENCDecryptor.decryptCopy(progressiveFile(sencBody), hex) }
    }

    @Test fun trafTrunTruncated() {
        // trun 声明 2 个样本且每样本带 size 字段，但只给了 1 个 size：第二个样本读 size 时越界
        val trun = full("trun", be(2) + be(8) + be(32), 0x201)
        val file = fragmentedFile(be(1) + be(1000) + be(32), 0x20018, listOf(trun))
        assertTruncatedFailure { CENCDecryptor.decryptCopy(file, hex) }
    }

    @Test fun trafTfhdTruncated() {
        // tfhd flags 声明带 default_sample_size，但 box 在 trackId 后就结束了
        val file = fragmentedFile(be(1), 0x10, listOf(full("trun", be(1), 0)))
        assertTruncatedFailure { CENCDecryptor.decryptCopy(file, hex) }
    }

    @Test fun trakStszTruncated() {
        // stsz 声明 2 个样本尺寸，但只给了 1 条记录
        val stszBody = be(0) + be(2) + be(plain.size)
        val sencBody = be(0) + be(1) + iv
        assertTruncatedFailure { CENCDecryptor.decryptCopy(progressiveFile(sencBody, stszBody), hex) }
    }

    @Test fun validSencStillDecrypts() {
        // 对照：完整合法的 senc 仍正常解析解密（与 CENCDecryptorTest 的 4 个测试互补）
        val sencBody = be(0) + be(1) + iv
        val out = CENCDecryptor.decryptCopy(progressiveFile(sencBody), hex)
        assertArrayEquals(plain, out.takeLast(plain.size).toByteArray())
    }
}

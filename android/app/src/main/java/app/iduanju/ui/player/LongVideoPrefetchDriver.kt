package app.iduanju.ui.player

import androidx.media3.common.C
import androidx.media3.datasource.DataSpec
import androidx.media3.datasource.cache.CacheDataSource
import androidx.media3.datasource.cache.CacheWriter
import androidx.media3.exoplayer.ExoPlayer
import app.iduanju.core.playback.HlsMedia
import app.iduanju.core.playback.LongVideoPrefetcher
import app.iduanju.core.playback.Mp4Chunks
import app.iduanju.core.playback.PrefetchSettings
import app.iduanju.core.playback.PrefetchUnit
import java.io.File
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import okhttp3.Request

/**
 * U17: drives the long-video byte-budget prefetcher for one playing item.
 *
 * Units come from the media playlist (HLS) or from 2 MB chunks of a progressive MP4; the core
 * [LongVideoPrefetcher] decides which units to fetch so the bytes ahead of the playhead reach the
 * budget. Each unit is written into [LongVideoCache] with `CacheWriter`, so the player — which reads
 * long videos through that same cache — serves prefetched segments from disk instead of the network.
 *
 * Deliberately not a loopback proxy (iOS `LocalHLSProxy`): Android has no proxy in the playback
 * path, and ExoPlayer's `CacheDataSource` already reads through a `SimpleCache`. The iOS
 * `SegmentFeed` (streaming a partially-downloaded segment) is likewise omitted: a unit is only
 * served complete, and a partially cached span is continued from upstream by the player.
 */
internal class LongVideoPrefetchDriver(
    private val player: ExoPlayer,
    private val playable: Playable,
    private val budgetBytes: Long,
) {
    private val stateLock = Any()
    private var prefetcher: LongVideoPrefetcher? = null
    private var startJob: Job? = null
    private var pollJob: Job? = null
    private var timeAxis = true
    private var totalBytes = 0L
    @Volatile private var stopped = false

    fun start(scope: CoroutineScope) {
        stop()
        synchronized(stateLock) {
            stopped = false
            startJob = scope.launch(Dispatchers.IO) {
                val units = try {
                    loadUnits()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    null
                } ?: return@launch
                if (units.isEmpty() || stopped || !isActive) return@launch
                val engine = LongVideoPrefetcher(
                    budgetBytes = budgetBytes,
                    headers = PlayerHttp.safe(playable.headers),
                    scope = scope,
                    fetch = { unit, headers -> fetchUnit(unit, headers) },
                    isLowStorage = { usableSpace() < PrefetchSettings.LOW_STORAGE_BYTES },
                    onLowStorage = { android.util.Log.i("IDJ", "long-video prefetch paused: low storage") },
                )
                val installed = synchronized(stateLock) {
                    if (stopped || !isActive) false else {
                        prefetcher = engine
                        true
                    }
                }
                if (!installed) {
                    engine.stop()
                    return@launch
                }
                engine.setUnits(units)
                try {
                    engine.setPosition(currentAxisPosition())
                } catch (e: CancellationException) {
                    engine.stop()
                    throw e
                } catch (e: Exception) {
                    // Player released or in a bad state before first poll; abort cleanly without crashing scope.
                    engine.stop()
                    return@launch
                }
                val nextPoll = scope.launch(Dispatchers.IO) {
                    while (isActive && !stopped) {
                        delay(1_000)
                        if (stopped) break
                        try {
                            engine.setPosition(currentAxisPosition())
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            // Player released or in a bad state between polls; skip this tick.
                        }
                    }
                }
                val kept = synchronized(stateLock) {
                    if (stopped || !isActive) false else {
                        pollJob = nextPoll
                        true
                    }
                }
                if (!kept) {
                    nextPoll.cancel()
                    engine.stop()
                }
            }
        }
    }

    fun stop() {
        val (sJob, pJob, engine) = synchronized(stateLock) {
            stopped = true
            val tuple = Triple(startJob, pollJob, prefetcher)
            startJob = null
            pollJob = null
            prefetcher = null
            tuple
        }
        sJob?.cancel()
        pJob?.cancel()
        engine?.stop()
    }

    /**
     * Current playhead on the units' axis: seconds for HLS, bytes for MP4 chunks.
     *
     * Read on [Dispatchers.Main]: ExoPlayer is confined to its application thread, while
     * this driver runs on IO, so reading the position there crashes with a wrong-thread error.
     */
    private suspend fun currentAxisPosition(): Double = withContext(Dispatchers.Main) {
        if (timeAxis) return@withContext player.currentPosition / 1000.0
        val duration = player.duration.takeIf { it > 0 && it != C.TIME_UNSET } ?: return@withContext 0.0
        player.currentPosition.toDouble() / duration * totalBytes
    }

    private fun usableSpace(): Long =
        runCatching { android.os.Environment.getDataDirectory().usableSpace }.getOrDefault(Long.MAX_VALUE)

    /** HLS: media-playlist units. MP4: 2 MB chunks over the whole file. Null when not prefetchable. */
    private fun loadUnits(): List<PrefetchUnit>? {
        return when {
            playable.hls -> loadHlsUnits()
            playable.kind == MediaKind.Progressive -> loadMp4Units()
            else -> null
        }
    }

    private fun loadHlsUnits(): List<PrefetchUnit>? {
        val text: String
        val base: String
        if (playable.uri.startsWith("/")) {
            // Ad-stripped local playlist (EpisodeCache.localPlaylist): HLSLocal already absolutized
            // every segment URL, so the base only matters for a stray relative line.
            val f = File(playable.uri)
            if (!f.isFile || f.length() > 2_000_000L) return null
            text = runCatching { f.readText() }.getOrNull() ?: return null
            base = "https://localhost/"
        } else {
            val client = PlayerHttp.quick(playable.lan, 15_000, playable.uri)
            val req = Request.Builder().url(playable.uri)
                .apply { PlayerHttp.safe(playable.headers).forEach { (k, v) -> header(k, v) } }.build()
            text = try {
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) return null
                    PlayerHttp.playlist(resp)
                }
            } catch (e: CancellationException) { throw e } catch (e: Exception) { return null }
            base = playable.uri
        }
        // Sliding-window live playlists change under us; prefetching them is pointless.
        if ("#EXT-X-ENDLIST" !in text && "#EXT-X-PLAYLIST-TYPE:VOD" !in text) return null
        timeAxis = true
        return HlsMedia.parse(text, base)
    }

    private fun loadMp4Units(): List<PrefetchUnit>? {
        val total = contentLength() ?: return null
        totalBytes = total
        timeAxis = false
        return Mp4Chunks.units(playable.uri, total)
    }

    /** Total bytes of the MP4: `Range: bytes=0-0` first, then a HEAD `Content-Length`. */
    private fun contentLength(): Long? {
        val headers = PlayerHttp.safe(playable.headers)
        val client = PlayerHttp.quick(playable.lan, 8_000, playable.uri)
        runCatching {
            val rangeReq = Request.Builder().url(playable.uri)
                .apply { headers.forEach { (k, v) -> header(k, v) } }
                .header("Range", "bytes=0-0").build()
            client.newCall(rangeReq).execute().use { resp ->
                resp.header("Content-Range")?.substringAfterLast('/')?.toLongOrNull()?.takeIf { it > 0 }?.let { return it }
            }
        }
        return runCatching {
            val headReq = Request.Builder().url(playable.uri)
                .apply { headers.forEach { (k, v) -> header(k, v) } }
                .head().build()
            client.newCall(headReq).execute().use { resp ->
                resp.header("Content-Length")?.toLongOrNull()?.takeIf { it > 0 }
            }
        }.getOrNull()
    }

    /** Downloads one unit into the long-video cache; returns the bytes now held for it. */
    private suspend fun fetchUnit(unit: PrefetchUnit, headers: Map<String, String>): Int = withContext(Dispatchers.IO) {
        val cache = LongVideoCache.get() ?: throw IOException("prefetch cache unavailable")
        val spec = DataSpec.Builder().setUri(unit.url)
            .setPosition(unit.range?.first ?: 0L)
            .setLength(unit.range?.let { it.last - it.first + 1 } ?: C.LENGTH_UNSET.toLong())
            .build()
        val upstream = PlayerSources.http(headers, playable.lan, unit.url)
        val source = CacheDataSource.Factory().setCache(cache).setUpstreamDataSourceFactory(upstream).createDataSource()
        var bytes = 0L
        val listener = object : CacheWriter.ProgressListener {
            override fun onProgress(requestLength: Long, bytesCached: Long, newBytesCached: Long) {
                bytes = bytesCached
            }
        }
        val writer = CacheWriter(source, spec, null, listener)
        try {
            runInterruptible { writer.cache() }
        } catch (e: CancellationException) {
            writer.cancel()
            throw e
        }
        bytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }
}

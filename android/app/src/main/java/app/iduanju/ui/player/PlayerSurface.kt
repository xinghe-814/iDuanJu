@file:androidx.annotation.OptIn(androidx.media3.common.util.UnstableApi::class)

package app.iduanju.ui.player

import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.Player
import androidx.media3.common.text.CueGroup
import androidx.media3.ui.AspectRatioFrameLayout
import androidx.media3.ui.CaptionStyleCompat
import androidx.media3.ui.PlayerView
import androidx.media3.ui.SubtitleView
import kotlin.math.ceil
import app.iduanju.core.hongguo.HGEpisode
import app.iduanju.ui.components.Motion

/** Centre-zone drag distances. */
internal object EpisodeSwipe {
    /** Fraction of the player height (capped at [MAX]) the drag must pass before releasing switches the episode. */
    const val THRESHOLD = 0.14f
    val MAX = 105.dp
    val FLICK_VELOCITY = 750.dp
    val FLICK_DISTANCE = 36.dp
}

/**
 * The video with everything that moves with it: 画面比例 zoom, the follow-finger offset, the first-frame handoff and
 * the neighbouring episode / channel sliding in. Drag and zoom are read in layer blocks, so they redraw without
 * recomposing.
 */
@Composable
internal fun PlayerSurface(session: PlayerSession, ui: PlayerUi, enhance: EnhanceState, aspect: Float, height: Float, nextDrama: NextDramaController, modifier: Modifier = Modifier) {
    // 画面比例 铺满: a Compose-side zoom of the FIT-sized video. PlayerView.resizeMode = ZOOM only re-lays out the inner
    // AspectRatioFrameLayout, which the AndroidView holder often skips (outer size unchanged), and does nothing visible
    // for 9:16 sources that already match the screen or carry baked-in letterbox bars.
    val target = remember(ui.fill, session.videoAspect, aspect) {
        if (!ui.fill) 1f
        else (if (session.videoAspect > 0f && aspect > 0f) maxOf(aspect / session.videoAspect, session.videoAspect / aspect) else 1.22f).coerceIn(1.18f, 2.4f)
    }
    val zoom = animateFloatAsState(target, tween(Motion.MEDIUM), label = "videoZoom")
    Box(modifier.background(Color.Black)) {
        Box(Modifier.fillMaxSize().graphicsLayer { translationY = ui.dragY }) {
            VideoView(session, ui, enhance, zoom.value, Modifier.fillMaxSize().clipToBounds().graphicsLayer { scaleX = zoom.value; scaleY = zoom.value })
        }
        if (session.shade) Box(Modifier.fillMaxSize().background(Color.Black))
        // First frame of the new episode until the player renders it (no second ExoPlayer / MediaCodec).
        session.handoff?.let { bmp ->
            Box(Modifier.fillMaxSize().background(Color.Black)) {
                Image(remember(bmp) { bmp.asImageBitmap() }, null, Modifier.fillMaxSize().clipToBounds().graphicsLayer { scaleX = zoom.value; scaleY = zoom.value },
                    contentScale = if (ui.fill) ContentScale.Crop else ContentScale.Fit)
            }
        }
        DragNeighbour(session, ui, height, nextDrama)
    }
}

@Composable
private fun VideoView(session: PlayerSession, ui: PlayerUi, enhance: EnhanceState, zoom: Float, modifier: Modifier) {
    // Y4: persisted user subtitle-size step (0 = 小 ×0.85, 1 = 默认, 2 = 大 ×1.15).
    val ctx = LocalContext.current
    val sizeStep = remember { PlayerPrefs.getSubtitleSizeStep(ctx) }
    val sizeScale = when (sizeStep) { 0 -> 0.85f; 2 -> 1.15f; else -> 1f }
    // Y4/Y6: base fractional size + live long-cue shrink, shared by the update block and the
    // cue listener below. Plain holder, not Compose State: the listener mutates it off the
    // composition, and the update block reads it.
    val sizing = remember { SubtitleSizing() }
    // Y6: shrink the font while a cue would wrap past MAX_SUBTITLE_LINES, restore when it ends.
    val cueListener = remember(session.player) {
        object : Player.Listener {
            override fun onCues(cueGroup: CueGroup) {
                val scale = longCueShrinkScale(sizing, cueGroup)
                if (scale != sizing.shrinkScale) {
                    sizing.shrinkScale = scale
                    applySubtitleFraction(sizing)
                }
            }
        }
    }
    DisposableEffect(session.player) {
        session.player.addListener(cueListener)
        onDispose { session.player.removeListener(cueListener) }
    }
    AndroidView(
        factory = {
            (android.view.LayoutInflater.from(it).inflate(app.iduanju.R.layout.player_texture_view, null) as PlayerView).apply {
                useController = false
                setBackgroundColor(android.graphics.Color.TRANSPARENT)
                setShutterBackgroundColor(android.graphics.Color.TRANSPARENT)
                setKeepContentOnPlayerReset(true)
                resizeMode = AspectRatioFrameLayout.RESIZE_MODE_FIT
                layoutParams = FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
                subtitleView?.apply {
                    setStyle(CaptionStyleCompat(android.graphics.Color.WHITE, android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT,
                        CaptionStyleCompat.EDGE_TYPE_OUTLINE, 0xCC000000.toInt(), null))
                    setFractionalTextSize(SubtitleView.DEFAULT_TEXT_SIZE_FRACTION * 0.92f)
                }
                sizing.view = subtitleView
                player = session.player
                (videoSurfaceView as? android.view.TextureView)?.let { tv ->
                    tv.isOpaque = true
                    enhance.textureView = tv
                }
            }
        },
        update = { view ->
            // Re-run on every new video size: the aspect-ratio frame inside must be laid out again.
            session.videoAspect
            if (view.player !== session.player) view.player = session.player
            view.findViewById<android.view.View>(androidx.media3.ui.R.id.exo_content_frame)?.requestLayout()
            val tv = view.videoSurfaceView as? android.view.TextureView
            tv?.isOpaque = true
            if (tv !== enhance.textureView) enhance.textureView = tv
            view.subtitleView?.let { sv ->
                if (sizing.view !== sv) sizing.view = sv
                // Y4: size from the smaller view dimension, not height only, times the persisted
                // user step. The old height-only fraction gave ~39dp in portrait (800dp tall)
                // and ~20dp in landscape (400dp tall) from the same fraction; min-dimension
                // sizing gives both ~19-20dp at the default step. Falls back to the old
                // fraction before the first layout (width/height still 0).
                val w = view.width.toFloat(); val h = view.height.toFloat()
                sizing.baseFraction = if (w > 0f && h > 0f)
                    minOf(w, h) * SubtitleView.DEFAULT_TEXT_SIZE_FRACTION * 0.92f * sizeScale / h
                else SubtitleView.DEFAULT_TEXT_SIZE_FRACTION * 0.92f
                applySubtitleFraction(sizing)
                // F6 + Y5: the whole VideoView — including the SubtitleView inside PlayerView — is scaled
                // about its centre by `zoom`, so the subtitle bottom edge (42% of the height below
                // centre at the default 8% bottom padding) moves to 42% * zoom and is clipped out of
                // view once zoom > ~1.19. Pull the bottom padding up so the bottom edge stays at 42%
                // below centre: b' = 0.5 - 0.42 / zoom. (The (zoom-1)/2 rule of thumb overshoots: at
                // 2.4x it would push the subtitles to mid-screen.)
                // Y5 reuses the same formula with a larger base when the bottom console is up:
                // the console (BottomConsole, PlayerChrome.kt) overlays the video at
                // Alignment.BottomCenter and is ~150dp tall in portrait / ~120dp in landscape,
                // far above the default 8% padding (~64dp portrait). The base below is the
                // console top (+8dp margin) as a fraction of the view height, so the subtitle
                // bottom edge stays above the console at any zoom; when the console hides, the
                // base falls back to the 8% default and F6 behaves exactly as before. Reading
                // ui.showChrome / ui.locked here re-runs this block when the chrome toggles.
                val def = SubtitleView.DEFAULT_BOTTOM_PADDING_FRACTION
                val chromeVisible = ui.showChrome && !ui.locked
                val consoleDp = if (w > h) 120f else 150f
                val density = view.resources.displayMetrics.density
                val chromeBase = if (chromeVisible && h > 0f) ((consoleDp + 8f) * density / h).coerceIn(def, 0.45f) else def
                val base = maxOf(def, chromeBase)
                val fraction = if (zoom <= 1f) base else (0.5f - (0.5f - base) / zoom).coerceIn(base, 0.45f)
                sv.setBottomPaddingFraction(fraction); sv.requestLayout()
            }
        },
        onRelease = { sizing.view = null; it.player = null },
        modifier = modifier,
    )
}

/** Y4/Y6: the SubtitleView's base fractional size and the live long-cue shrink factor. */
private class SubtitleSizing {
    var view: SubtitleView? = null
    var baseFraction: Float = SubtitleView.DEFAULT_TEXT_SIZE_FRACTION * 0.92f
    /** < 1 while a cue longer than [MAX_SUBTITLE_LINES] is showing; 1 otherwise. */
    var shrinkScale: Float = 1f
    var appliedFraction: Float = -1f
}

/** Y6: max subtitle lines on screen. */
private const val MAX_SUBTITLE_LINES = 3

/** Applies base × shrink once; repeated calls with the same value are a no-op, so the update
 * block and the cue listener never fight each other into a layout loop. */
private fun applySubtitleFraction(sizing: SubtitleSizing) {
    val sv = sizing.view ?: return
    val target = sizing.baseFraction * sizing.shrinkScale
    if (target != sizing.appliedFraction) {
        sv.setFractionalTextSize(target)
        sizing.appliedFraction = target
    }
}

/** CJK / full-width glyphs occupy ~1 em, Latin/digits ~0.5 em — used to estimate wrapped lines. */
private fun Char.isFullWidth(): Boolean = this in '\u2E80'..'\u9FFF' || this in '\uAC00'..'\uD7AF' ||
    this in '\uF900'..'\uFAFF' || this in '\uFF00'..'\uFFEF' || this in '\u3000'..'\u303F'

/** Y6: estimates how many lines [cueGroup] wraps to at the base size, from the text length and
 * the view width (explicit '\n' breaks count as line starts). Returns the shrink scale that
 * fits the cues into [MAX_SUBTITLE_LINES] (1f when they already fit; never below 0.6f, so a
 * very long cue stays readable instead of shrinking to nothing). */
private fun longCueShrinkScale(sizing: SubtitleSizing, cueGroup: CueGroup): Float {
    val sv = sizing.view ?: return 1f
    val vw = sv.width.toFloat(); val vh = sv.height.toFloat()
    if (vw <= 0f || vh <= 0f) return 1f
    val fontPx = sizing.baseFraction * vh
    var lines = 0
    for (cue in cueGroup.cues) {
        val text = cue.text?.toString().orEmpty()
        if (text.isEmpty()) continue
        for (seg in text.split('\n')) {
            var em = 0f
            for (ch in seg) em += if (ch.isFullWidth()) 1f else 0.5f
            lines += maxOf(1, ceil(em * fontPx / (vw * 0.92f)).toInt())
        }
    }
    return if (lines > MAX_SUBTITLE_LINES) (MAX_SUBTITLE_LINES.toFloat() / lines).coerceIn(0.6f, 1f) else 1f
}

/** What slides in under the finger: next / previous episode, channel, or the recommended drama after the last episode. */
@Composable
private fun DragNeighbour(session: PlayerSession, ui: PlayerUi, height: Float, nextDrama: NextDramaController) {
    val dir by remember(ui) { derivedStateOf { if (ui.dragY < -0.5f) 1 else if (ui.dragY > 0.5f) -1 else 0 } }
    if (dir == 0) return
    val index = session.neighbour(dir)
    val ep = index?.let { session.episodes.getOrNull(it) }
    val place = Modifier.fillMaxSize().graphicsLayer { translationY = ui.dragY + if (dir > 0) height else -height }
    if (ep != null) {
        if (session.channelList) ChannelPreview(ep, index + 1, place) else EpisodeFramePreview(ep, ui.fill, place)
        return
    }
    val pick = nextDrama.swipePick?.takeIf { dir > 0 } ?: return
    val threshold = with(androidx.compose.ui.platform.LocalDensity.current) { minOf(height * EpisodeSwipe.THRESHOLD, EpisodeSwipe.MAX.toPx()) }
    val armed by remember(threshold) { derivedStateOf { kotlin.math.abs(ui.dragY) > threshold } }
    NextDramaSwitchPreview(pick = pick, armed = armed, modifier = place)
}

/** The cached first video frame, or a clean black card with the episode number. */
@Composable
private fun EpisodeFramePreview(ep: HGEpisode, fill: Boolean, modifier: Modifier) {
    val bmp = remember(ep.vid) { EpisodeCache.peekFirstFrame(ep.vid)?.asImageBitmap() }
    Box(modifier.background(Color.Black), contentAlignment = Alignment.Center) {
        if (bmp != null) Image(bmp, null, Modifier.fillMaxSize(), contentScale = if (fill) ContentScale.Crop else ContentScale.Fit)
        else Text(ep.title.takeIf { it.isNotBlank() && it.length <= 24 } ?: "第 ${ep.ep} 集", color = Color.White.copy(0.5f), fontSize = 16.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun ChannelPreview(ep: HGEpisode, number: Int, modifier: Modifier) {
    Column(modifier.background(Color.Black).padding(horizontal = 40.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
        Text("%03d".format(number), color = Color.White.copy(0.45f), fontSize = 15.sp, fontWeight = FontWeight.Medium)
        Text(ep.title.ifBlank { "频道 $number" }, color = Color.White, fontSize = 24.sp, lineHeight = 31.sp, fontWeight = FontWeight.Bold, maxLines = 2, overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.Center, modifier = Modifier.padding(top = 8.dp))
        ep.page?.takeIf { it.isNotBlank() }?.let { Text(it, color = Color.White.copy(0.55f), fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp)) }
    }
}

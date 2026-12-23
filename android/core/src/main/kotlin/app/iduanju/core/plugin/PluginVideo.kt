package app.iduanju.core.plugin

import app.iduanju.core.hongguo.*
import app.iduanju.core.util.Base64Codec
import app.iduanju.core.util.ContentFilter
import app.iduanju.core.util.NetGuard
import app.iduanju.core.util.ProviderException
import org.json.JSONArray
import org.json.JSONObject

/** iOS PluginOut — sanitising readers for plugin output. */
object PluginOut {
    val allowedHeaders = setOf("referer", "user-agent", "origin", "accept", "accept-language")
    fun s(v: Any?, max: Int = 300): String = when (v) { is String -> v; is Number -> v.toString(); else -> "" }.trim().take(max)
    fun url(v: Any?): String { val u = s(v, 2000); return if (u.startsWith("https://") || u.startsWith("http://")) u else "" }
    fun strings(v: Any?, max: Int = 30): List<String> { val a = v as? JSONArray ?: return emptyList(); return (0 until minOf(a.length(), max)).map { s(a.opt(it), 60) }.filter { it.isNotEmpty() } }
    fun headers(v: Any?): Map<String, String> { val o = v as? JSONObject ?: return emptyMap(); return o.keys().asSequence().filter { it.lowercase() in allowedHeaders }.associateWith { s(o.opt(it), 500) }.filterValues { value -> value.none { it.code<32 || it.code==127 } } }
    fun categories(v: Any?): List<VideoCategory> {
        val a = v as? JSONArray ?: return emptyList()
        return (0 until minOf(a.length(), 60)).mapNotNull { i -> val c = a.optJSONObject(i) ?: return@mapNotNull null
            val id = s(c.opt("id")); val name = s(c.opt("name"), 40)
            val group = s(c.opt("group"), 30).ifEmpty { null }
            if (id.isEmpty() || name.isEmpty() || ContentFilter.isBlocked(listOf(name, id))) null
            else VideoCategory(id, name, isRank = c.optBoolean("isRank", false), group = group, isHome = c.optBoolean("isHome", false)) }
    }
    fun objs(v: Any?, max: Int): List<JSONObject> { val a = v as? JSONArray ?: return emptyList(); return (0 until minOf(a.length(), max)).mapNotNull { a.optJSONObject(it) } }
}

/** iOS JSVideoProvider — maps idj1 video/shortdrama/live plugin output onto the app's series/episode/stream models. */
class PluginVideo(val inst: PluginInstance, private val extraDomains: List<String> = emptyList()) {
    val m get() = inst.bundle.manifest
    val pid get() = m.id
    private val media get() = DomainPolicy(m.mediaDomains + m.httpDomains + extraDomains + inst.host.currentExtraDomains())
    var categories: List<VideoCategory> = emptyList(); private set
    private val seriesCache = java.util.Collections.synchronizedMap(
        object : LinkedHashMap<String, HGSeries>(128, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, HGSeries>?): Boolean = size > 1000
        }
    )

    private fun transformOf(v: Any?): JSONObject? {
        val o = v as? JSONObject ?: return null
        return if (o.optString("type") in setOf("stripes", "aes", "xor")) o else null
    }

    private fun allowsMediaHost(h: String): Boolean {
        if (NetGuard.isIPLiteral(h)) return false
        if (media.allows(h)) return true
        return inst.host.allowsMedia(h)
    }

    private fun cover(u: String, headers: Map<String, String> = emptyMap(), transform: JSONObject? = null): String {
        val h = runCatching { java.net.URI(u).host }.getOrNull() ?: return ""
        if (!allowsMediaHost(h)) return ""
        // Ciphertext CDNs (黄果 pic.gwvoos.com 等) must go through PluginMedia so the fetcher can decrypt even
        // when an older plugin omits coverTransform; handing the raw URL to Coil renders a broken poster.
        val encrypted = transform != null ||
            app.iduanju.core.huangguo.CoverCrypto.kind(u) != app.iduanju.core.huangguo.CoverCrypto.Kind.plain
        return if (headers.isNotEmpty() || encrypted) PluginMedia.ref(pid, u, headers, transform) else u
    }

    private fun series(o: JSONObject): HGSeries? {
        val id = PluginOut.s(o.opt("id")); val title = PluginOut.s(o.opt("title"), 200)
        if (id.isEmpty() || title.isEmpty()) return null
        val tags = PluginOut.strings(o.opt("tags")) + PluginOut.strings(o.opt("badges"))
        if (ContentFilter.isBlocked(listOf(title) + tags)) return null
        val orient = o.optString("orientation")
        val item = HGSeries(
            seriesId = sid(pid, id),
            title = title,
            cover = cover(PluginOut.url(o.opt("cover")), PluginOut.headers(o.opt("coverHeaders")), transformOf(o.opt("coverTransform"))),
            subtitle = PluginOut.s(o.opt("remarks"), 40).ifEmpty { null },
            author = PluginOut.strings(o.opt("actors")).joinToString(" ").ifEmpty { PluginOut.s(o.opt("author"), 80).ifEmpty { null } },
            episodeCount = o.optInt("episodeCount", 0),
            playCount = o.optLong("playCount", 0L),
            followCount = o.optLong("followCount", 0L),
            orientation = if (orient == "portrait" || orient == "landscape") orient else null,
            isNew = o.optBoolean("isNew", false),
            tags = tags,
            rank = o.optInt("rank", 0),
            isLive = m.type == PluginType.live || o.optBoolean("isLive", false),
        )
        seriesCache[item.seriesId] = item
        return item
    }

    private fun page(v: Any?, p: Int): HGPage {
        val o = v as? JSONObject ?: JSONObject()
        val items = PluginOut.objs(o.opt("items"), 500).mapNotNull(::series)
        val nextOff = if (o.has("nextOffset") && !o.isNull("nextOffset")) o.optInt("nextOffset", p + 1) else p + 1
        val nextCur = PluginOut.s(o.opt("nextCursor"), 500).ifEmpty { null }
        val sess = PluginOut.s(o.opt("sessionId"), 500).ifEmpty { null }
        return HGPage(items, o.optBoolean("hasMore") && items.isNotEmpty(), nextOff, nextCur, sess)
    }

    /** categoryId "" = 推荐 (home). */
    fun list(categoryId: String, p: Int): HGPage {
        if (categoryId.isEmpty()) {
            if (p > 1) return HGPage(emptyList(), false)
            val r = inst.call("home", JSONObject()) as? JSONObject ?: JSONObject()
            categories = PluginOut.categories(r.opt("categories"))
            if ((r.optJSONArray("items")?.length() ?: 0) > 0) return page(r, 1)
            val first = categories.firstOrNull() ?: return HGPage(emptyList(), false)
            return page(inst.call("category", JSONObject().put("id", first.id).put("page", 1).put("filters", JSONObject())), 1)
        }
        return page(inst.call("category", JSONObject().put("id", categoryId).put("page", p).put("filters", JSONObject())), p)
    }

    /** Board paging supporting both page-number plugins and offset/sessionId rank plugins. */
    fun listBoard(categoryId: String, page: Int = 1, offset: Int? = null, sessionId: String? = null, seenIds: List<String> = emptyList()): HGPage {
        if (categoryId.isEmpty()) return list("", page)
        val arg = JSONObject().put("id", categoryId).put("page", page).put("filters", JSONObject())
        if (offset != null && seenIds.isNotEmpty()) arg.put("offset", offset)
        if (!sessionId.isNullOrEmpty()) arg.put("sessionId", sessionId)
        if (seenIds.isNotEmpty()) arg.put("seenIds", JSONArray(seenIds.take(200)))
        return page(inst.call("category", arg), page)
    }

    /** Optional multi-dimensional filter panel (`filterPanel({ genre })`). */
    fun filterPanel(genre: String = ""): HGPanel {
        val o = inst.call("filterPanel", JSONObject().put("genre", genre)) as? JSONObject ?: JSONObject()
        val rows = PluginOut.objs(o.opt("rows"), 20).mapNotNull { r ->
            val type = PluginOut.s(r.opt("type"), 60)
            val name = PluginOut.s(r.opt("name"), 40).ifEmpty { type }
            val items = PluginOut.objs(r.opt("items"), 100).mapNotNull { it ->
                val id = PluginOut.s(it.opt("id"), 80)
                val label = PluginOut.s(it.opt("name"), 40)
                if (id.isEmpty() || label.isEmpty() || ContentFilter.isBlocked(listOf(label))) null else HGFilterOption(id, label)
            }
            if (type.isEmpty() || items.isEmpty()) return@mapNotNull null
            val st = when (val raw = r.opt("selectType")) {
                is Number -> raw.toInt()
                is String -> if (raw == "single") 2 else 1
                else -> 2
            }
            HGFilterRow(type, name, st, items)
        }
        return HGPanel(rows)
    }

    /** Optional multi-dimensional filtered query (`category({ id: "__filter", filters, offset, sessionId, seenIds })`). */
    fun filteredList(filterIds: List<String>, offset: Int = 0, sessionId: String? = null, seenIds: List<String> = emptyList()): HGPage {
        val p = maxOf(1, offset / 12 + 1)
        val arg = JSONObject()
            .put("id", "__filter")
            .put("page", p)
            .put("filters", JSONArray(filterIds))
            .put("offset", offset)
            .put("seenIds", JSONArray(seenIds.take(200)))
        if (!sessionId.isNullOrEmpty()) arg.put("sessionId", sessionId)
        return page(inst.call("category", arg), p)
    }

    /** Optional search suggestions (`suggestions({ keyword, limit })`). */
    fun suggestions(keyword: String, limit: Int = 10): List<HGSeries> {
        val raw = inst.call("suggestions", JSONObject().put("keyword", keyword).put("limit", limit), 10.0, countWatchdog = false)
        val arr = when (raw) {
            is JSONObject -> raw.optJSONArray("items")
            is JSONArray -> raw
            else -> null
        } ?: return emptyList()
        return PluginOut.objs(arr, limit).mapNotNull(::series).distinctBy { it.seriesId }
    }

    /** Optional people / actor ranking (`peopleRank({ offset, sessionId, limit, startRank })`). */
    fun peopleRank(offset: Int = 0, sessionId: String = "", limit: Int = 20, startRank: Int = 0): HGActorRankPage {
        val o = inst.call(
            "peopleRank",
            JSONObject().put("offset", offset).put("sessionId", sessionId).put("limit", limit).put("startRank", startRank),
            20.0
        ) as? JSONObject ?: JSONObject()
        val actors = PluginOut.objs(o.opt("items"), 100).mapIndexedNotNull { idx, raw ->
            val id = PluginOut.s(raw.opt("id"), 80)
            val name = PluginOut.s(raw.opt("name"), 80)
            if (id.isEmpty() || name.isEmpty() || ContentFilter.isBlocked(listOf(name))) return@mapIndexedNotNull null
            val avatar = cover(PluginOut.url(raw.opt("avatar")), PluginOut.headers(raw.opt("avatarHeaders")))
            val rank = raw.optInt("rank", startRank + idx + 1)
            val score = PluginOut.s(raw.opt("score") ?: raw.opt("heat"), 80)
            val intro = PluginOut.s(raw.opt("intro"), 500)
            val subTitles = PluginOut.strings(raw.opt("subTitles"), 10)
            HGRankedActor(
                id = id, name = name, avatar = avatar, rank = rank, score = score, intro = intro,
                works = subTitles, change = raw.optInt("change", 3), changeNum = raw.optInt("changeNum", 0),
            )
        }
        val nextOff = o.optInt("nextOffset", offset + actors.size)
        val sess = PluginOut.s(o.opt("sessionId"), 500).ifEmpty { sessionId }
        return HGActorRankPage(
            actors = actors,
            date = PluginOut.s(o.opt("rankDate"), 40),
            hasMore = o.optBoolean("hasMore") && actors.isNotEmpty(),
            nextOffset = nextOff,
            sessionId = sess,
        )
    }

    /** Optional person / actor detail + filmography (`person({ id })`). */
    fun person(id: String): Pair<HGActorProfile, HGActorWorks> {
        val o = inst.call("person", JSONObject().put("id", id), 20.0) as? JSONObject ?: JSONObject()
        val p = o.optJSONObject("person") ?: o
        val actor = HGCelebrity(
            id = PluginOut.s(p.opt("id"), 80).ifEmpty { id },
            name = PluginOut.s(p.opt("name"), 80),
            avatar = cover(PluginOut.url(p.opt("avatar")), PluginOut.headers(p.opt("avatarHeaders"))),
            role = PluginOut.s(p.opt("role"), 80),
            intro = PluginOut.s(p.opt("intro"), 2000),
            pluginId = pid,
        )
        val related = PluginOut.objs(o.opt("related"), 40).mapNotNull { r ->
            val rid = PluginOut.s(r.opt("id"), 80); val rname = PluginOut.s(r.opt("name"), 80)
            if (rid.isEmpty() || rname.isEmpty()) null else HGCelebrity(
                id = rid, name = rname, avatar = cover(PluginOut.url(r.opt("avatar"))),
                role = PluginOut.s(r.opt("role"), 80), intro = PluginOut.s(r.opt("intro"), 500), pluginId = pid,
            )
        }
        val works = PluginOut.objs(o.opt("works"), 300).mapNotNull(::series).distinctBy { it.seriesId }
        val total = maxOf(o.optInt("total", 0), works.size)
        return HGActorProfile(actor, related) to HGActorWorks(works, total)
    }

    fun hasExport(name: String): Boolean = inst.has(name)

    /** Generic auth/account raw calls (idj1 optional exports). iOS counts none of these toward the watchdog. */
    fun callRaw(fn: String, arg: JSONObject = JSONObject(), timeout: Double = 20.0): JSONObject =
        (inst.call(fn, arg, timeout, countWatchdog = false) as? JSONObject) ?: JSONObject()

    fun search(q: String, p: Int, cursor: String? = null): HGPage {
        val arg = JSONObject().put("keyword", q).put("page", p)
        if (!cursor.isNullOrEmpty()) arg.put("cursor", cursor)
        return page(inst.call("search", arg), p)
    }

    fun detail(series: HGSeries, page: Int = 1, cursor: String? = null): HGSeriesDetail {
        seriesCache[series.seriesId] = series
        return detail(
            seriesSid = series.seriesId,
            page = page,
            cursor = cursor,
            fallbackTitle = series.title,
            fallbackCover = series.cover,
            fallbackSubtitle = series.subtitle.orEmpty(),
            fallbackTags = series.tags,
        )
    }

    fun detail(
        seriesSid: String,
        page: Int = 1,
        cursor: String? = null,
        fallbackTitle: String = "",
        fallbackCover: String = "",
        fallbackSubtitle: String = "",
        fallbackTags: List<String> = emptyList(),
    ): HGSeriesDetail {
        val id = parseSid(seriesSid)?.second ?: throw ProviderException.invalid("插件条目 id 无效")
        val cached = seriesCache[seriesSid]
        val hintTitle = fallbackTitle.ifBlank { cached?.title.orEmpty() }
        val hintCover = fallbackCover.ifBlank { cached?.cover.orEmpty() }
        val hintDesc = fallbackSubtitle.ifBlank { cached?.subtitle.orEmpty() }
        val hintTags = fallbackTags.ifEmpty { cached?.tags.orEmpty() }
        val isLivePlugin = m.type == PluginType.live

        fun synthesizedLiveDetail(
            title: String = hintTitle,
            cover: String = hintCover,
            desc: String = hintDesc,
            tags: List<String> = hintTags,
            epLabel: String = "",
        ): HGSeriesDetail {
            val resolvedTitle = title.ifBlank { id }
            if (ContentFilter.isBlocked(listOf(resolvedTitle) + tags)) throw ProviderException.unsupported("该内容已被过滤")
            val ep = HGEpisode(
                ep = 1,
                vid = epVid(pid, id, id),
                duration = 0,
                title = resolvedTitle,
            )
            return HGSeriesDetail(
                seriesId = seriesSid,
                title = resolvedTitle,
                cover = cover,
                desc = desc,
                totalEps = 1,
                episodes = listOf(ep),
                tags = tags,
                episodeLabel = epLabel.ifEmpty { "直播" },
                source = m.name,
                isLive = true,
            )
        }

        // Detail-less `type: "live"` plugins only require `play`: synthesize a playable single-channel detail.
        if (isLivePlugin && ("detail" !in m.capabilities || !inst.has("detail"))) {
            return synthesizedLiveDetail()
        }

        val safePage = page.coerceAtLeast(1)
        val arg = JSONObject().put("id", id).put("page", safePage)
        if (!cursor.isNullOrEmpty()) arg.put("cursor", cursor)
        val o = try {
            inst.call("detail", arg) as? JSONObject ?: JSONObject()
        } catch (e: PluginException) {
            if (isLivePlugin && e.code == "E_UNSUPPORTED") return synthesizedLiveDetail()
            throw e
        }
        val title = PluginOut.s(o.opt("title"), 200).ifEmpty { if (isLivePlugin) hintTitle.ifBlank { id } else hintTitle }
        val tags = PluginOut.strings(o.opt("tags")).ifEmpty { if (isLivePlugin) hintTags else emptyList() }
        if (ContentFilter.isBlocked(listOf(title) + tags)) throw ProviderException.unsupported("该内容已被过滤")
        val rawLines = PluginOut.objs(o.opt("lines"), 20)
        val rawPlayLines = rawLines.mapIndexedNotNull { li, line ->
            val lineName = PluginOut.s(line.opt("name"), 40).ifEmpty { "线路 ${li + 1}" }
            val lineEps = PluginOut.objs(line.opt("episodes"), 3000).mapIndexedNotNull { i, e ->
                val eid = PluginOut.s(e.opt("id"), 2000); if (eid.isEmpty()) null
                else HGEpisode(i + 1, epVid(pid, id, eid), e.optInt("duration"), PluginOut.s(e.opt("name"), 80).ifEmpty { "第${i + 1}集" }, page = lineName)
            }.mapIndexed { i, e -> e.copy(ep = i + 1) }
            if (lineEps.isEmpty()) null else HGPlayLine(id = "l$li", name = lineName, episodes = lineEps)
        }
        // Y13: per-line caps (20 lines x 3000 episodes) still allow 60,000 HGEpisode objects
        // from one detail() call. Cap the total across all lines (see capTotalEpisodes); the
        // top-level `episodes` array is already capped at 3000 (< the total cap), so it needs
        // no extra handling.
        val playLines = capTotalEpisodes(rawPlayLines)
        val topLevelEps = if (playLines.isEmpty()) {
            PluginOut.objs(o.opt("episodes"), 3000).mapIndexedNotNull { i, e ->
                val eid = PluginOut.s(e.opt("id"), 2000); if (eid.isEmpty()) null
                else HGEpisode(i + 1, epVid(pid, id, eid), e.optInt("duration"), PluginOut.s(e.opt("name"), 80).ifEmpty { "第${i + 1}集" })
            }.mapIndexed { i, e -> e.copy(ep = i + 1) }
        } else emptyList()
        val parsedEps = playLines.firstOrNull()?.episodes ?: topLevelEps
        val cast = PluginOut.objs(o.opt("cast"), 40).mapNotNull { c ->
            val cname = PluginOut.s(c.opt("name"), 80)
            if (cname.isEmpty()) null else HGCelebrity(
                id = PluginOut.s(c.opt("id"), 80), name = cname,
                avatar = cover(PluginOut.url(c.opt("avatar"))),
                role = PluginOut.s(c.opt("role"), 80), intro = PluginOut.s(c.opt("intro"), 500),
                pluginId = pid,
            )
        }
        val rawSeasons = PluginOut.objs(o.opt("seasons"), 30).mapNotNull(::series).distinctBy { it.seriesId }
        val seasons = if (rawSeasons.any { app.iduanju.core.hongguo.SeasonParser.parse(it.title).explicit }) {
            app.iduanju.core.hongguo.SeasonParser.sorted(rawSeasons)
        } else {
            rawSeasons
        }
        val actorNames = if (cast.isNotEmpty()) cast.map { it.name } else PluginOut.strings(o.opt("actors"))
        val epLabel = PluginOut.s(o.opt("episodeLabel"), 40)
        val isListMode = PluginOut.s(o.opt("mode"), 20).equals("list", ignoreCase = true)
        val nested = if (isListMode) {
            PluginOut.objs(o.opt("items"), 2000).mapNotNull(::series).distinctBy { it.seriesId }
        } else emptyList()
        val rawNestedTotal = if (isListMode) maxOf(o.optInt("total", 0), o.optInt("totalCount", 0)) else 0
        val nestedTotal = if (isListMode) maxOf(rawNestedTotal, nested.size) else 0
        val nestedHasMore = isListMode && o.optBoolean("hasMore", false)
        val nestedNextPage = if (isListMode) maxOf(safePage + 1, o.optInt("nextPage", safePage + 1)) else safePage + 1
        val nestedNextCursor = if (isListMode) {
            PluginOut.s(o.opt("nextCursor") ?: o.opt("cursor"), 500).ifEmpty { null }
        } else null
        val blocks = parseBlocks(
            raw = o.opt("blocks"),
            media = media,
            pid = pid,
            learnedUA = inst.host.learnedUA,
            skipDns = inst.host.fixture != null,
            log = { inst.host.log(it) },
            onCheckHost = { h -> allowsMediaHost(h) },
        )
        val isLiveDetail = isLivePlugin || o.optBoolean("isLive", false)
        val eps = if (isLiveDetail && parsedEps.isEmpty() && nested.isEmpty() && blocks.isEmpty()) {
            listOf(HGEpisode(ep = 1, vid = epVid(pid, id, id), duration = 0, title = title.ifBlank { id }))
        } else parsedEps
        val resolvedCover = cover(PluginOut.url(o.opt("cover")), PluginOut.headers(o.opt("coverHeaders")), transformOf(o.opt("coverTransform")))
            .ifEmpty { nested.firstOrNull { it.cover.isNotEmpty() }?.cover.orEmpty() }
            .ifEmpty { hintCover }
        val resolvedDesc = org.jsoup.parser.Parser.unescapeEntities(PluginOut.s(o.opt("desc"), 4000), false)
            .replace(Regex("[\\s\\u00a0]+"), " ").trim()
            .ifEmpty { if (isLiveDetail) hintDesc else "" }
        return HGSeriesDetail(
            seriesId = seriesSid,
            title = title,
            cover = resolvedCover,
            desc = resolvedDesc,
            author = PluginOut.s(o.opt("director") ?: o.opt("author"), 80),
            actors = actorNames,
            onlineTime = o.optLong("onlineTime", 0L),
            totalEps = maxOf(o.optInt("totalEps", 0), eps.size),
            episodes = eps,
            relatedSeries = seasons,
            cast = cast,
            tags = tags,
            favoriteCount = o.optLong("favoriteCount", 0L),
            episodeLabel = epLabel.ifEmpty {
                when {
                    nested.isNotEmpty() -> "共 ${maxOf(nestedTotal, nested.size)} 部作品"
                    isLiveDetail -> if (eps.size > 1) "共${eps.size}个频道" else "直播"
                    eps.size > 1 -> "共${eps.size}集"
                    m.type == PluginType.shortdrama -> if (eps.isNotEmpty()) "共${eps.size}集" else "短剧"
                    else -> "长视频"
                }
            },
            releaseTime = o.optLong("releaseTime", 0L),
            rating = o.optDouble("rating", 0.0).let { if (it.isNaN()) 0.0 else it },
            ratingCount = PluginOut.s(o.opt("ratingCount"), 40),
            hotText = PluginOut.s(o.opt("hotText"), 40),
            source = m.name,
            lines = playLines,
            isLive = isLiveDetail,
            blocks = blocks,
            nestedItems = nested,
            nestedHasMore = nestedHasMore,
            nestedTotal = nestedTotal,
            nestedNextPage = nestedNextPage,
            nestedNextCursor = nestedNextCursor,
        )
    }

    internal fun parseBlocks(
        raw: Any?,
        media: DomainPolicy,
        pid: String,
        learnedUA: String? = null,
        skipDns: Boolean = false,
        log: (String) -> Unit = {},
        onCheckHost: ((String) -> Boolean)? = null,
    ): List<HGDetailBlock> = Companion.parseBlocks(raw, media, pid, learnedUA, skipDns, log, onCheckHost)

    /** P5: the same public-HTTPS-443 SSRF guard as stream URLs, shared by the danmaku address
     * below. An address fails when it is not plain `https` on port 443, carries userinfo, is (or
     * resolves to) a non-public IP, or cannot be parsed at all. */
    private fun isBlockedPublicUrl(u: String): Boolean {
        val url = runCatching { java.net.URI(u) }.getOrNull(); val host = url?.host
        return when {
            url == null || host == null || url.scheme != "https" || url.rawUserInfo != null || (url.port != -1 && url.port != 443) -> true
            NetGuard.isIPLiteral(host) -> NetGuard.isBlockedIP(host.trim('[', ']'))
            else -> inst.host.fixture == null && NetGuard.resolvesToBlocked(host)
        }
    }

    /** Y13: cap the total episode count across all play lines at [MAX_DETAIL_EPISODES_TOTAL].
     * Lines are kept in plugin order; the line where the budget runs out is cut mid-list and
     * later lines are dropped entirely. Episode numbers inside a cut line stay contiguous
     * (1..N) because the per-line renumbering already ran before this is called. */
    private fun capTotalEpisodes(lines: List<HGPlayLine>): List<HGPlayLine> {
        val total = lines.sumOf { it.episodes.size }
        if (total <= MAX_DETAIL_EPISODES_TOTAL) return lines
        inst.host.log("⚠ 详情返回集数过多（$total 集），已截断至 $MAX_DETAIL_EPISODES_TOTAL 集")
        var remaining = MAX_DETAIL_EPISODES_TOTAL
        val out = ArrayList<HGPlayLine>(lines.size)
        for (line in lines) {
            if (remaining <= 0) break
            if (line.episodes.size <= remaining) {
                out += line; remaining -= line.episodes.size
            } else {
                out += line.copy(episodes = line.episodes.take(remaining)); remaining = 0
            }
        }
        return out
    }

    /**
     * Y2: validate one inline HLS manifest. Returns the text when usable, null otherwise — and
     * logs the reason instead of silently dropping it (the old code fell back to fetching the
     * playlist by URL with no trace, which may be stale/expired). The cap is aligned with
     * [PluginInstance.MAX_RESULT_JSON_CHARS] (8 MB): the manifest text is already in memory
     * inside the parsed play() JSON, so accepting up to that envelope adds no new peak memory,
     * while dropping the stream outright would break legit long playlists whose URL playlist
     * may be stale. Anything over the cap cannot arrive through [PluginInstance.call] anyway
     * (it throws E_MEMORY first), so the over-cap branch is defense-in-depth for direct
     * resolve() callers.
     */
    internal fun inlineManifestOf(raw: String, where: String): String? {
        if (raw.isEmpty()) return null
        if (!raw.contains("#EXTM3U")) {
            inst.host.log("✕ 内联清单无效（缺少 #EXTM3U），已忽略 $where")
            return null
        }
        if (raw.length > MAX_INLINE_MANIFEST_CHARS) {
            inst.host.log("✕ 内联清单过大（${raw.length} 字符，超过上限 $MAX_INLINE_MANIFEST_CHARS），已回退到按 URL 拉取 $where")
            return null
        }
        return raw
    }

    fun resolve(ep: HGEpisode): HGResolvedVideo {
        val (_, sidRaw, eid) = parseEp(ep.vid)
            ?: parseSid(ep.vid)?.let { (p, s) -> Triple(p, s, s) }
            ?: throw ProviderException.invalid("插件剧集 id 无效")
        val o = inst.call("play", JSONObject().put("line", ep.page ?: "").put("episodeId", eid).put("id", sidRaw)) as? JSONObject ?: JSONObject()
        // Y8: PluginOut.objs caps at MAX_STREAMS; log when the plugin offered more, so the
        // dropped tail is visible instead of silently vanishing (a distinct quality or a
        // backup line may sit past the cap). The cap itself stays: 12 parsed streams bound
        // the per-call validation/DNS work, and reordering by quality would need reliable
        // quality labels — stream `name` is free text and cannot be trusted for dedup.
        val rawStreamCount = o.optJSONArray("streams")?.length() ?: 0
        if (rawStreamCount > MAX_STREAMS) {
            inst.host.log("⚠ 插件返回 $rawStreamCount 条流，超出上限 $MAX_STREAMS 条，已丢弃后 ${rawStreamCount - MAX_STREAMS} 条")
        }
        val offeredStreams = PluginOut.objs(o.opt("streams"), MAX_STREAMS)
        val streams = offeredStreams.mapIndexedNotNull { i, st ->
            val u = PluginOut.url(st.opt("url"))
            val url = runCatching { java.net.URI(u) }.getOrNull(); val host = url?.host
            // Session-authorized playback URLs: allow any public HTTPS-443 CDN host (including public
            // IP-literal nodes with valid IP TLS certs) while enforcing strict scheme/port/credential/
            // non-private-IP/public-DNS SSRF guards.
            if (isBlockedPublicUrl(u)) {
                inst.host.log("✕ 丢弃非公网 HTTPS 的流地址 ${host ?: u.take(40)}"); return@mapIndexedNotNull null
            }
            val fmt = st.optString("format").lowercase().ifEmpty { if (isM3u8Url(u)) "hls" else "mp4" }
            var key = PluginOut.s(st.opt("key"), 64)
            var inlineManifest: String? = null
            // P7: a hls.keys entry that does not decode to exactly 16 bytes is unusable; remember it
            // so the stream is dropped below instead of silently playing key-less.
            var keyInvalid = false
            // Y2: an unusable inline manifest used to be silently dropped and resolve() fell back
            // to fetching the playlist by URL — which may be stale/expired — with no trace.
            // inlineManifestOf logs the reason (invalid, or over the cap).
            inlineManifest = inlineManifestOf(st.optString("hlsManifest"), "hlsManifest")
            if (inlineManifest == null) {
                st.optJSONObject("hls")?.let { hlsObj ->
                    val m = hlsObj.optString("manifest")
                    inlineManifest = inlineManifestOf(m, "hls.manifest")
                    if (key.isEmpty()) {
                        hlsObj.optJSONObject("keys")?.let { km ->
                            // Y3: single-key only. HGStream carries one `key` and
                            // EpisodeCache.localPlaylist() rewrites every #EXT-X-KEY to that one
                            // local key file, so key rotation cannot be expressed from this file
                            // alone — passing the map through would need a keys field on HGStream
                            // (core/hongguo) plus per-segment rewriting in localPlaylist() (app
                            // side). Log loudly when a plugin sends more than one key instead of
                            // silently using an arbitrary first entry; segments encrypted with
                            // the other keys will fail to decrypt, and the log is the only
                            // diagnosis. Key names are sorted so the choice is deterministic
                            // (JSONObject key order is undefined).
                            val keyNames = km.keys().asSequence().toList().sorted()
                            if (keyNames.size > 1) {
                                inst.host.log("⚠ HLS 多 key（${keyNames.size} 个：${keyNames.joinToString(",")}），当前只支持单 key，轮换分片可能无法解密")
                            }
                            val firstKey = keyNames.asSequence().mapNotNull { km.optString(it).takeIf(String::isNotBlank) }.firstOrNull()
                            if (firstKey != null) {
                                val kd = runCatching { Base64Codec.decode(firstKey) }.getOrNull()
                                if (kd != null && kd.size == 16) key = kd.joinToString("") { "%02x".format(it) }
                                else keyInvalid = true
                            }
                        }
                    }
                }
            }
            // P7: a non-empty key that is not a valid 16-byte hex key means this encrypted stream can
            // never decrypt. Drop the stream and log it, like an invalid URL, instead of playing it
            // key-less (which fails later as undecodable video with no diagnosis). This also keeps a
            // garbage non-empty key from pushing the stream down the mp4Cenc path in `kind` below:
            // only a validated key reaches that check.
            if (keyInvalid || (key.isNotEmpty() && !isValidHlsKeyHex(key))) {
                inst.host.log("✕ 丢弃 key 无效的流地址 ${host ?: u.take(40)}"); return@mapIndexedNotNull null
            }
            val kind = when {
                fmt == "cenc" -> HGStreamKind.mp4Cenc
                fmt == "hls" || inlineManifest != null -> HGStreamKind.hls
                key.isNotEmpty() -> HGStreamKind.mp4Cenc
                else -> HGStreamKind.mp4Clear
            }
            val h = PluginOut.headers(st.opt("headers")).toMutableMap()
            if (h.keys.none { it.equals("user-agent", true) }) h["User-Agent"] = inst.host.learnedUA ?: PluginHost.DEFAULT_UA
            // P2: plugin streams are public HTTPS-443 by construction (see the SSRF guards above), so they never
            // legitimately lead into the local network. lan=false routes every fetch of this stream — sniff,
            // playlist, prefetch and ExoPlayer — through the guarded client (PlayerLanGuard DNS filtering +
            // network interceptor), which OkHttp re-runs on each redirect hop: a 30x to a private IP is
            // refused at the transport layer, while a legitimate CDN 302 (public -> public) still works.
            // lan=true stays reserved for sources that are explicitly allowed to be local (e.g. TG files,
            // Hongguo/Huangguo direct streams); do not flip this back without a redirect-safety review.
            HGStream("p$i", PluginOut.s(st.opt("name"), 40).ifEmpty { host }, u, key = key, kind = kind, headers = h, hlsManifest = inlineManifest, lan = false)
        }
        // Y7: distinguish "the plugin returned no streams" from "every stream it returned
        // failed validation" — the old message blamed the plugin for returning nothing when
        // the SSRF/key guards had actually dropped everything, which sent debugging down the
        // wrong path (ask the plugin for an address, instead of checking the guard/allowlist).
        // N counts the streams actually examined (offeredStreams, already capped by Y8);
        // each individual drop is already logged above with its reason.
        if (streams.isEmpty()) {
            if (offeredStreams.isEmpty()) throw ProviderException.upstream("插件没有返回可播放的公网 HTTPS 地址")
            inst.host.log("✕ 插件返回的 ${offeredStreams.size} 条流全部未通过安全校验，已丢弃")
            throw ProviderException.upstream("插件返回的地址未通过安全校验（已丢弃 ${offeredStreams.size} 条）")
        }
        val first = streams.first()
        // P5: the danmaku address gets the same public-HTTPS-443 SSRF guards as stream URLs
        // (isBlockedPublicUrl above). A rejected address is dropped with a log line, not passed on:
        // otherwise it would be a second, unguarded fetch channel into the local network.
        // The fetch side is guarded as well — ExternalDanmaku.fetch defaults to the guarded client
        // (lan=false), and callers pass the owning stream's lan (plugin streams are lan=false
        // since P2), so a 30x to a private address is refused at the transport layer too.
        val danmakuRaw = PluginOut.url(o.opt("danmaku"))
        val danmaku = danmakuRaw.takeIf { it.isNotEmpty() && !isBlockedPublicUrl(it) }
        if (danmakuRaw.isNotEmpty() && danmaku == null) inst.host.log("✕ 丢弃非公网 HTTPS 的弹幕地址 ${danmakuRaw.take(60)}")
        return HGResolvedVideo(ep.vid, first.url, streams = streams, expiresAt = normalizeExpiresAt(o.optLong("expiresAt")),
            danmaku = danmaku)
    }

    fun hasDanmaku(): Boolean = "danmaku" in m.capabilities || DANMAKU_EXPORT_RE.containsMatchIn(inst.bundle.source)

    /** Official or third-party comments through the plugin's `danmaku` export (docs/plugins/SPEC_ZH.md). Blocking. */
    fun danmaku(episodeVid: String): HGDanmakuResult {
        if (!hasDanmaku()) return HGDanmakuResult(emptyList(), error = "当前片源不支持弹幕")
        val (_, sidRaw, eid) = parseEp(episodeVid) ?: return HGDanmakuResult(emptyList(), error = "插件剧集 id 无效")
        val raw = try {
            val arg = JSONObject()
                .put("episodeKey", eid)
                .put("episodeId", eid)
                .put("seriesId", sidRaw)
                .put("id", sidRaw)
                .put("from", 0)
                .put("to", 0)
            inst.call("danmaku", arg, 27.0)
        } catch (e: PluginException) {
            return HGDanmakuResult(emptyList(), error = e.friendly)
        }
        return parseDanmakuPayload(raw)
    }

    private fun parseDanmakuPayload(raw: Any?): HGDanmakuResult {
        val maxItems = 12_000
        if (raw is String) {
            val items = parseXmlDanmaku(raw, maxItems)
            return HGDanmakuResult(items, truncated = items.size >= maxItems)
        }
        val obj = raw as? JSONObject
        val xml = obj?.optString("xml", "")?.ifEmpty { obj.optString("raw", "") }.orEmpty()
        if (xml.isNotEmpty()) {
            val items = parseXmlDanmaku(xml, maxItems)
            return HGDanmakuResult(items, truncated = items.size >= maxItems)
        }
        val arr: JSONArray = when {
            raw is JSONArray -> raw
            obj != null -> listOf("items", "danmaku", "danmuku", "data", "comments")
                .firstNotNullOfOrNull { obj.optJSONArray(it) } ?: JSONArray()
            else -> JSONArray()
        }
        val items = ArrayList<HGDanmaku>()
        val seen = HashSet<String>()
        for (i in 0 until minOf(arr.length(), maxItems * 2)) {
            val parsed = parseSingleDanmaku(arr.opt(i)) ?: continue
            if (!seen.add(String.format("%.3f|", parsed.time) + parsed.text)) continue
            items.add(parsed)
            if (items.size >= maxItems) break
        }
        items.sortBy { it.time }
        return HGDanmakuResult(items, truncated = (obj?.optBoolean("truncated") == true) || arr.length() > maxItems)
    }

    private fun parseSingleDanmaku(entry: Any?): HGDanmaku? {
        if (entry is JSONArray && entry.length() >= 5) {
            val t = numVal(entry.opt(0)) ?: return null
            if (!t.isFinite() || t < 0 || t > 604_800) return null
            val txt = PluginOut.s(entry.opt(4), 200)
            if (txt.isEmpty()) return null
            return HGDanmaku(t, txt, 0, normColor(entry.opt(2)), normMode(entry.opt(1)))
        }
        val row = entry as? JSONObject ?: return null
        val p = row.optString("p", "")
        if (p.isNotEmpty()) {
            val txt = PluginOut.s(row.opt("m") ?: row.opt("text") ?: row.opt("c"), 200)
            if (txt.isEmpty()) return null
            val fields = p.split(",")
            val t = fields.firstOrNull()?.toDoubleOrNull() ?: return null
            if (!t.isFinite() || t < 0 || t > 604_800) return null
            val colorInt = (if (fields.size >= 5) fields[3] else fields.getOrNull(2))?.toIntOrNull()
            val color = colorInt?.let { String.format("#%06X", it.coerceIn(0, 0xFFFFFF)) } ?: normColor(row.opt("color"))
            val mode = normMode(fields.getOrNull(1) ?: row.opt("mode"))
            return HGDanmaku(t, txt, row.optInt("likes", 0).coerceAtLeast(0), color, mode)
        }
        val text = PluginOut.s(row.opt("text") ?: row.opt("content") ?: row.opt("m"), 200)
        if (text.isEmpty() || text.length > 200) return null
        val time = numVal(row.opt("time")) ?: numVal(row.opt("progress"))?.let { it / 1000.0 } ?: return null
        if (!time.isFinite() || time < 0 || time > 604_800) return null
        return HGDanmaku(time, text, row.optInt("likes", 0).coerceAtLeast(0), normColor(row.opt("color")), normMode(row.opt("mode")))
    }

    private fun parseXmlDanmaku(xml: String, limit: Int): List<HGDanmaku> {
        val out = ArrayList<HGDanmaku>()
        val re = Regex("""<d\b[^>]*\bp\s*=\s*"([^"]+)"[^>]*>([\s\S]*?)</d>""", RegexOption.IGNORE_CASE)
        for (m in re.findAll(xml)) {
            val p = m.groupValues[1]
            val body = m.groupValues[2]
                .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&apos;", "'").trim()
            val item = parseSingleDanmaku(JSONObject().put("p", p).put("m", body)) ?: continue
            out.add(item)
            if (out.size >= limit) break
        }
        out.sortBy { it.time }
        return out
    }

    private fun numVal(v: Any?): Double? = when (v) {
        is Number -> v.toDouble()
        is String -> v.trim().toDoubleOrNull()
        else -> null
    }

    private fun normColor(raw: Any?): String {
        if (raw is Number) return String.format("#%06X", raw.toInt().coerceIn(0, 0xFFFFFF))
        val s = PluginOut.s(raw, 16).trim()
        if (Regex("^#[0-9A-Fa-f]{6}$").matches(s)) return s.uppercase()
        if (Regex("^[0-9A-Fa-f]{6}$").matches(s)) return "#" + s.uppercase()
        s.toIntOrNull()?.let { return String.format("#%06X", it.coerceIn(0, 0xFFFFFF)) }
        return "#FFFFFF"
    }

    private fun normMode(raw: Any?): HGDanmaku.Mode = when (PluginOut.s(raw, 12).lowercase()) {
        "top", "5" -> HGDanmaku.Mode.top
        "bottom", "4" -> HGDanmaku.Mode.bottom
        else -> HGDanmaku.Mode.scroll
    }

    companion object {
        /** Y8: max streams parsed from one play() result; more are logged and dropped. */
        const val MAX_STREAMS = 12
        /** Y2: max inline HLS manifest size; aligned with [PluginInstance.MAX_RESULT_JSON_CHARS]
         * (8 MB) — see [PluginVideo.inlineManifestOf]. */
        const val MAX_INLINE_MANIFEST_CHARS = 8 shl 20
        /** Y13: max total episodes across all play lines in one detail() result. */
        const val MAX_DETAIL_EPISODES_TOTAL = 5000

        /** P7: a usable HLS/CENC key is exactly 16 bytes of hex — even length, hex characters only,
         * decoding to 16 bytes (32 hex chars). Anything else can never decrypt and must be dropped
         * at parse time, not carried into [HGStream]. */
        internal fun isValidHlsKeyHex(key: String): Boolean {
            if (key.isEmpty() || key.length % 2 != 0) return false
            if (!key.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
            return key.length / 2 == 16
        }

        /** F4: plugin `expiresAt` arrives with no agreed unit — seconds or milliseconds. Normalize
         * to epoch milliseconds at parse time so readers can compare against
         * `System.currentTimeMillis()`; 0 / missing stays 0 (never expires). Values below 1e12
         * (seconds until year 33658) are treated as seconds and multiplied by 1000. The Hongguo
         * path keeps seconds and compares in seconds (HGClientResolve.kt:53); plugin values are
         * normalized here instead, so both sides agree on what `expiresAt` means after parsing. */
        internal fun normalizeExpiresAt(raw: Long): Long = when {
            raw <= 0 -> 0
            raw < 1_000_000_000_000L -> raw * 1000
            else -> raw
        }

        /** F7: `.m3u8` must be judged on the last path segment's extension, not a substring of the
         * whole URL — a query like `?x=.m3u8`, a fragment like `#…m3u8`, or a path segment like
         * `/m3u8-files/` must not make a plain MP4 stream HLS. */
        internal fun isM3u8Url(u: String): Boolean {
            val path = u.substringBefore('?').substringBefore('#')
            val last = path.substringAfterLast('/')
            return last.substringAfterLast('.', "").equals("m3u8", ignoreCase = true)
        }

        internal fun parseBlocks(
            raw: Any?,
            media: DomainPolicy,
            pid: String,
            learnedUA: String? = null,
            skipDns: Boolean = false,
            log: (String) -> Unit = {},
            onCheckHost: ((String) -> Boolean)? = null,
        ): List<HGDetailBlock> {
            val list = PluginOut.objs(raw, 80)
            if (list.isEmpty()) return emptyList()
            fun transformOfObj(v: Any?): JSONObject? {
                val o = v as? JSONObject ?: return null
                return if (o.optString("type") in setOf("stripes", "aes", "xor")) o else null
            }
            fun hostAllowed(h: String): Boolean = !NetGuard.isIPLiteral(h) && (media.allows(h) || onCheckHost?.invoke(h) == true)
            fun safeImage(u: String, headers: Map<String, String> = emptyMap(), transform: JSONObject? = null): String {
                val h = runCatching { java.net.URI(u).host }.getOrNull() ?: return ""
                if (!hostAllowed(h)) return ""
                return if (headers.isNotEmpty() || transform != null) PluginMedia.ref(pid, u, headers, transform) else u
            }
            val out = ArrayList<HGDetailBlock>()
            for ((idx, item) in list.withIndex()) {
                when (val blockType = PluginOut.s(item.opt("type"), 20).lowercase()) {
                    "text" -> {
                        val rawText = (item.opt("text") as? String)?.trim()?.take(12000).orEmpty()
                        if (rawText.isEmpty() || ContentFilter.isBlocked(listOf(rawText))) continue
                        val heading = PluginOut.s(item.opt("style"), 20).equals("heading", ignoreCase = true)
                        out += HGDetailBlock.Text(id = "b$idx", text = rawText, heading = heading)
                    }
                    "image" -> {
                        val u = PluginOut.url(item.opt("url"))
                        val ref = safeImage(u, PluginOut.headers(item.opt("headers")), transformOfObj(item.opt("transform")))
                        if (ref.isEmpty()) continue
                        val caption = PluginOut.s(item.opt("caption"), 300).ifEmpty { null }
                        if (caption != null && ContentFilter.isBlocked(listOf(caption))) continue
                        out += HGDetailBlock.Image(id = "b$idx", url = ref, caption = caption)
                    }
                    "video", "audio" -> {
                        val isAudio = blockType == "audio"
                        val u = PluginOut.url(item.opt("url"))
                        val uri = runCatching { java.net.URI(u) }.getOrNull()
                        val host = uri?.host
                        if (uri == null || host == null || uri.scheme != "https" || uri.rawUserInfo != null ||
                            (uri.port != -1 && uri.port != 443) || !hostAllowed(host) ||
                            (!skipDns && NetGuard.resolvesToBlocked(host))
                        ) {
                            log("✕ 丢弃非公网或未授权的详情媒体块 ${host ?: u.take(40)}")
                            continue
                        }
                        val fmt = PluginOut.s(item.opt("format"), 16).lowercase().ifEmpty {
                            if (u.lowercase().contains(".m3u8")) "hls" else if (isAudio) "mp3" else "mp4"
                        }
                        val posterUrl = PluginOut.url(item.opt("poster"))
                        val posterRef = if (posterUrl.isNotEmpty()) {
                            safeImage(
                                posterUrl,
                                PluginOut.headers(item.opt("posterHeaders") ?: item.opt("headers")),
                                transformOfObj(item.opt("posterTransform") ?: item.opt("transform")),
                            ).ifEmpty { null }
                        } else null
                        val hdrs = LinkedHashMap(PluginOut.headers(item.opt("headers")))
                        if (hdrs.keys.none { it.equals("user-agent", ignoreCase = true) }) {
                            hdrs["User-Agent"] = learnedUA ?: PluginHost.DEFAULT_UA
                        }
                        val caption = PluginOut.s(item.opt("caption"), 300).ifEmpty { null }
                        if (caption != null && ContentFilter.isBlocked(listOf(caption))) continue
                        out += if (isAudio) {
                            HGDetailBlock.Audio(
                                id = "b$idx",
                                url = u,
                                format = fmt,
                                poster = posterRef,
                                headers = hdrs,
                                caption = caption,
                            )
                        } else {
                            HGDetailBlock.Video(
                                id = "b$idx",
                                url = u,
                                format = fmt,
                                poster = posterRef,
                                headers = hdrs,
                                caption = caption,
                            )
                        }
                    }
                }
            }
            return out
        }
        private val DANMAKU_EXPORT_RE = Regex("""(?:async\s+)?danmaku\s*(?:\(|:)""")
        private fun b64(s: String) = Base64Codec.encodeUrlNoPadding(s.toByteArray())
        private fun unb64(s: String) = String(Base64Codec.decodeUrl(s))
        fun isPlugin(id: String) = id.startsWith("plugin:")
        fun sid(pid: String, id: String) = "plugin:$pid:${b64(id)}"
        fun parseSid(s: String): Pair<String, String>? { val p = s.split(":"); return if (p.size == 3 && p[0] == "plugin") runCatching { p[1] to unb64(p[2]) }.getOrNull() else null }
        fun epVid(pid: String, id: String, ep: String) = "plugin:$pid:${b64(id)}:${b64(ep)}"
        fun parseEp(s: String): Triple<String, String, String>? { val p = s.split(":"); return if (p.size == 4 && p[0] == "plugin") runCatching { Triple(p[1], unb64(p[2]), unb64(p[3])) }.getOrNull() else null }
        fun pluginId(s: String): String? = s.split(":").takeIf { it.size >= 3 && it[0] == "plugin" }?.get(1)
    }
}

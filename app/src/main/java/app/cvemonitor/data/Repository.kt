package app.cvemonitor.data

import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.time.Duration
import java.time.Instant

class Repository(
    private val context: Context,
    private val db: AppDb,
    private val api: Api = Api(),
    private val feedClient: FeedClient = FeedClient(),
) {
    private val dao = db.dao()

    val cves = dao.observeCves()
    val terms = dao.observeTerms()
    val advisories = dao.observeAdvisories()
    val feeds = dao.observeFeeds()

    suspend fun addTerm(term: String) = dao.addTerm(WatchTerm(term.trim()))
    suspend fun removeTerm(term: String) = dao.removeTerm(term)
    suspend fun addFeed(url: String) {
        val clean = url.trim()
        val name = runCatching { java.net.URI(clean).host?.removePrefix("www.") }.getOrNull() ?: clean
        dao.addFeed(Feed(clean, name))
    }
    suspend fun removeFeed(url: String) = dao.removeFeed(url)

    /** Haalt de laatste dagen op, ruimt oude data op en geeft het aantal nieuwe items terug. */
    suspend fun refresh(notify: Boolean): Int = withContext(Dispatchers.IO) {
        val since = Instant.now().minus(Duration.ofDays(FETCH_DAYS))
        val errors = mutableListOf<Throwable>()
        val nvd = runCatching { api.nvd(since) }.getOrElse { errors += it; emptyList() }
        val kev = runCatching { api.kev(since) }.getOrElse { errors += it; emptyList() }
        val feedItems = dao.feeds().flatMap { feed ->
            runCatching { feedClient.fetch(feed) }.getOrElse { errors += it; emptyList() }
        }.filter { it.published >= since.toEpochMilli() }.distinctBy { it.link }
        if (nvd.isEmpty() && kev.isEmpty() && feedItems.isEmpty() && errors.isNotEmpty()) throw errors.first()

        val merged = LinkedHashMap<String, Cve>()
        nvd.forEach { merged[it.id] = it }
        kev.forEach { k -> merged[k.id] = merged[k.id]?.copy(kev = true) ?: k }

        val existing = dao.getAll(merged.keys.toList()).associateBy { it.id }
        val epss = runCatching { api.epss(merged.keys.toList()) }.getOrDefault(emptyMap())
        val final = merged.values.map { m ->
            val old = existing[m.id]
            m.copy(
                kev = m.kev || old?.kev == true,
                // KEV-only items hebben geen NVD-data; behoud wat al bekend was
                cvss = m.cvss ?: old?.cvss,
                severity = if (m.severity == "UNKNOWN") old?.severity ?: m.severity else m.severity,
                description = if (m.severity == "UNKNOWN" && old != null) old.description else m.description,
                products = if (m.severity == "UNKNOWN" && old != null) old.products + " " + m.products else m.products,
                epss = epss[m.id] ?: old?.epss,
            )
        }
        dao.upsertAll(final)
        val knownLinks = feedItems.map { it.link }.chunked(500).flatMap { dao.existingLinks(it) }.toSet()
        dao.upsertAdvisories(feedItems)
        val cutoff = Instant.now().minus(Duration.ofDays(RETAIN_DAYS)).toEpochMilli()
        dao.deleteOlderThan(cutoff)
        dao.deleteAdvisoriesOlderThan(cutoff)

        val fresh = final.filter { it.id !in existing }
        val freshAdvisories = feedItems.filter { it.link !in knownLinks }
        if (notify) notifyFor(fresh, freshAdvisories)
        fresh.size + freshAdvisories.size
    }

    private suspend fun notifyFor(fresh: List<Cve>, advisories: List<Advisory>) {
        val terms = dao.terms()
        val interesting = fresh.filter { it.kev || (terms.isNotEmpty() && it.matches(terms)) }
        val matchingAdvisories = advisories.filter { terms.isNotEmpty() && it.matches(terms) }
        if (interesting.isEmpty() && matchingAdvisories.isEmpty()) return
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, "Kritieke CVE's", NotificationManager.IMPORTANCE_HIGH),
        )
        interesting.take(5).forEach { show(manager, it, terms) }
        matchingAdvisories.take(5).forEach { a ->
            manager.notify(a.link.hashCode(), buildNotification("${a.source}: ${a.title}", a.summary))
        }
    }

    @SuppressLint("MissingPermission")
    private fun show(manager: NotificationManager, cve: Cve, terms: List<String>) {
        val tag = buildList {
            if (cve.kev) add("actief misbruikt")
            if (cve.matches(terms)) add("watchlist")
        }.joinToString(", ")
        manager.notify(cve.id.hashCode(), buildNotification("${cve.id} (${cve.severity}) - $tag", cve.description))
    }

    private fun buildNotification(title: String, text: String) =
        NotificationCompat.Builder(context, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setAutoCancel(true)
            .build()

    companion object {
        const val FETCH_DAYS = 7L
        const val RETAIN_DAYS = 10L
        private const val CHANNEL = "cve_alerts"
    }
}

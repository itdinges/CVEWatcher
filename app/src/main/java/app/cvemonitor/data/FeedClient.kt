package app.cvemonitor.data

import android.util.Xml
import okhttp3.OkHttpClient
import okhttp3.Request
import org.xmlpull.v1.XmlPullParser
import java.time.Instant
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter

/** Parser voor RSS 2.0 en Atom feeds. */
class FeedClient(private val client: OkHttpClient = OkHttpClient()) {
    fun fetch(feed: Feed): List<Advisory> {
        val request = Request.Builder().url(feed.url).header("User-Agent", "cve-monitor-android").build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) error("HTTP ${response.code} voor ${feed.url}")
            return parse(response.body!!.byteStream(), feed.name)
        }
    }

    private fun parse(stream: java.io.InputStream, source: String): List<Advisory> {
        val parser = Xml.newPullParser()
        parser.setInput(stream, null)
        val items = mutableListOf<Advisory>()
        var fields: MutableMap<String, String>? = null
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            val name = parser.name?.substringAfter(':')
            when (event) {
                XmlPullParser.START_TAG -> when {
                    name == "item" || name == "entry" -> fields = mutableMapOf()
                    fields != null && name == "link" -> {
                        // Atom: href-attribuut, RSS: tekst
                        val href = parser.getAttributeValue(null, "href")
                        fields["link"] = href ?: parser.nextText().trim()
                    }
                    fields != null && name in TEXT_FIELDS -> fields[name!!] = parser.nextText().trim()
                }
                XmlPullParser.END_TAG -> if ((name == "item" || name == "entry") && fields != null) {
                    toAdvisory(fields, source)?.let { items += it }
                    fields = null
                }
            }
            event = parser.next()
        }
        return items
    }

    private fun toAdvisory(f: Map<String, String>, source: String): Advisory? {
        val link = f["link"]?.takeIf { it.isNotBlank() } ?: return null
        val summary = (f["description"] ?: f["summary"] ?: f["content"] ?: "")
            .replace(Regex("<[^>]*>"), " ").replace(Regex("\\s+"), " ").trim()
        val date = f["pubDate"] ?: f["published"] ?: f["updated"] ?: f["date"]
        return Advisory(link, f["title"] ?: link, summary.take(600), source, parseDate(date))
    }

    private fun parseDate(value: String?): Long {
        if (value != null) {
            runCatching { return OffsetDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli() }
            runCatching { return OffsetDateTime.parse(value).toInstant().toEpochMilli() }
        }
        return Instant.now().toEpochMilli()
    }

    private companion object {
        val TEXT_FIELDS = setOf("title", "description", "summary", "content", "pubDate", "published", "updated", "date")
    }
}

package app.cvemonitor.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.Request
import java.time.Instant
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

@Serializable
private data class KevFeed(val vulnerabilities: List<KevItem> = emptyList())

@Serializable
private data class KevItem(
    val cveID: String,
    val vendorProject: String = "",
    val product: String = "",
    val vulnerabilityName: String = "",
    val shortDescription: String = "",
    val dateAdded: String,
)

@Serializable
private data class NvdResponse(
    val totalResults: Int = 0,
    val vulnerabilities: List<NvdVuln> = emptyList(),
)

@Serializable
private data class NvdVuln(val cve: NvdCve)

@Serializable
private data class NvdCve(
    val id: String,
    val published: String,
    val descriptions: List<NvdText> = emptyList(),
    val metrics: NvdMetrics = NvdMetrics(),
    val configurations: List<NvdConfig> = emptyList(),
)

@Serializable
private data class NvdText(val lang: String, val value: String)

@Serializable
private data class NvdMetrics(
    val cvssMetricV31: List<NvdMetric> = emptyList(),
    val cvssMetricV30: List<NvdMetric> = emptyList(),
)

@Serializable
private data class NvdMetric(val cvssData: NvdCvssData)

@Serializable
private data class NvdCvssData(val baseScore: Double, val baseSeverity: String)

@Serializable
private data class NvdConfig(val nodes: List<NvdNode> = emptyList())

@Serializable
private data class NvdNode(val cpeMatch: List<NvdCpe> = emptyList())

@Serializable
private data class NvdCpe(val criteria: String)

@Serializable
private data class EpssResponse(val data: List<EpssItem> = emptyList())

@Serializable
private data class EpssItem(val cve: String, val epss: String)

class Api(private val client: OkHttpClient = OkHttpClient()) {
    private val json = Json { ignoreUnknownKeys = true }
    private val nvdFormat = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS")

    private fun get(url: String): String {
        val request = Request.Builder().url(url).header("User-Agent", "cve-monitor-android").build()
        client.newCall(request).execute().use {
            if (!it.isSuccessful) error("HTTP ${it.code} voor $url")
            return it.body!!.string()
        }
    }

    /** CVE's die sinds [since] aan de CISA KEV-lijst zijn toegevoegd. */
    fun kev(since: Instant): List<Cve> {
        val feed = json.decodeFromString<KevFeed>(
            get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
        )
        return feed.vulnerabilities
            .map { it to LocalDate.parse(it.dateAdded).atStartOfDay().toInstant(ZoneOffset.UTC) }
            .filter { it.second >= since }
            .map { (k, added) ->
                Cve(
                    id = k.cveID,
                    description = "${k.vulnerabilityName}: ${k.shortDescription}",
                    cvss = null,
                    severity = "UNKNOWN",
                    published = added.toEpochMilli(),
                    kev = true,
                    epss = null,
                    products = "${k.vendorProject} ${k.product}",
                )
            }
    }

    /** HIGH en CRITICAL CVE's die sinds [since] zijn gepubliceerd (NVD staat één severity per request toe). */
    fun nvd(since: Instant): List<Cve> {
        val start = nvdFormat.format(LocalDateTime.ofInstant(since, ZoneOffset.UTC))
        val end = nvdFormat.format(LocalDateTime.ofInstant(Instant.now(), ZoneOffset.UTC))
        val result = mutableListOf<Cve>()
        for (severity in listOf("CRITICAL", "HIGH")) {
            var index = 0
            do {
                val page = json.decodeFromString<NvdResponse>(
                    get(
                        "https://services.nvd.nist.gov/rest/json/cves/2.0?cvssV3Severity=$severity" +
                            "&pubStartDate=$start&pubEndDate=$end&resultsPerPage=2000&startIndex=$index",
                    ),
                )
                page.vulnerabilities.forEach { result += it.cve.toCve() }
                index += page.vulnerabilities.size
            } while (page.vulnerabilities.isNotEmpty() && index < page.totalResults)
        }
        return result
    }

    /** EPSS-kans (0..1) per CVE-id. */
    fun epss(ids: List<String>): Map<String, Double> {
        val out = mutableMapOf<String, Double>()
        ids.chunked(100).forEach { chunk ->
            val response = json.decodeFromString<EpssResponse>(
                get("https://api.first.org/data/v1/epss?cve=${chunk.joinToString(",")}"),
            )
            response.data.forEach { item -> item.epss.toDoubleOrNull()?.let { out[item.cve] = it } }
        }
        return out
    }

    private fun NvdCve.toCve(): Cve {
        val metric = (metrics.cvssMetricV31 + metrics.cvssMetricV30).firstOrNull()?.cvssData
        val products = configurations.flatMap { it.nodes }.flatMap { it.cpeMatch }
            .mapNotNull { it.criteria.split(":").takeIf { p -> p.size > 4 }?.let { p -> "${p[3]} ${p[4]}" } }
            .distinct().joinToString(" ")
        return Cve(
            id = id,
            description = descriptions.firstOrNull { it.lang == "en" }?.value ?: "",
            cvss = metric?.baseScore,
            severity = metric?.baseSeverity ?: "UNKNOWN",
            published = LocalDateTime.parse(published).toInstant(ZoneOffset.UTC).toEpochMilli(),
            kev = false,
            epss = null,
            products = products,
        )
    }
}

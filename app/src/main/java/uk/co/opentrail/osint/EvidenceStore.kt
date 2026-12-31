package uk.co.opentrail.osint

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class EvidenceItem(
    val id: Long,
    val tool: String,
    val query: String,
    val result: String,
    val source: String,
    val sourceUrl: String,
    val capturedAt: Long
)

class EvidenceStore(context: Context) {
    private val prefs = context.getSharedPreferences("opentrail_evidence_v1", Context.MODE_PRIVATE)

    fun all(): List<EvidenceItem> {
        val array = runCatching { JSONArray(prefs.getString("items", "[]")) }.getOrElse { JSONArray() }
        return (0 until array.length()).mapNotNull { i ->
            val item = array.optJSONObject(i) ?: return@mapNotNull null
            EvidenceItem(
                item.optLong("id"), item.optString("tool"), item.optString("query"),
                item.optString("result"), item.optString("source"), item.optString("sourceUrl"),
                item.optLong("capturedAt")
            )
        }.sortedByDescending { it.capturedAt }
    }

    fun add(tool: String, query: String, result: String) {
        val source = when (tool) {
            "Domain RDAP", "IP intelligence" -> "rdap.org"
            "Certificate transparency" -> "crt.sh"
            "Username check" -> "GitHub public API"
            "DNS lookup", "Email analysis" -> "Android system DNS"
            "TLS certificate" -> "Target HTTPS endpoint"
            else -> "Local device analysis"
        }
        val url = when (tool) {
            "Domain RDAP" -> "https://rdap.org/domain/${query.substringAfter("://").substringBefore("/").substringBefore(":")}"
            "IP intelligence" -> "https://rdap.org/ip/$query"
            "Certificate transparency" -> "https://crt.sh/?q=%25.$query"
            "Username check" -> "https://github.com/$query"
            else -> ""
        }
        val item = EvidenceItem(System.currentTimeMillis(), tool, query, result, source, url, System.currentTimeMillis())
        save(all() + item)
    }

    fun delete(id: Long) = save(all().filterNot { it.id == id })

    private fun save(items: List<EvidenceItem>) {
        val array = JSONArray()
        items.forEach { item ->
            array.put(JSONObject().put("id", item.id).put("tool", item.tool)
                .put("query", item.query).put("result", item.result).put("source", item.source)
                .put("sourceUrl", item.sourceUrl).put("capturedAt", item.capturedAt))
        }
        prefs.edit().putString("items", array.toString()).apply()
    }
}

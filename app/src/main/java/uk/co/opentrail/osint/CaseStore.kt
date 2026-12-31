package uk.co.opentrail.osint

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class CaseNote(val id: Long, val title: String, val body: String, val createdAt: Long)

class CaseStore(context: Context) {
    private val prefs = context.getSharedPreferences("opentrail_cases_v2", Context.MODE_PRIVATE)

    fun all(): List<CaseNote> {
        val array = runCatching { JSONArray(prefs.getString("items", "[]")) }.getOrElse { JSONArray() }
        return (0 until array.length()).mapNotNull { index ->
            val item = array.optJSONObject(index) ?: return@mapNotNull null
            CaseNote(item.optLong("id"), item.optString("title"), item.optString("body"), item.optLong("createdAt"))
        }.sortedByDescending { it.createdAt }
    }

    fun add(title: String, body: String) {
        val notes = all().toMutableList()
        notes.add(CaseNote(System.currentTimeMillis(), title.trim(), body.trim(), System.currentTimeMillis()))
        save(notes)
    }

    fun delete(id: Long) = save(all().filterNot { it.id == id })

    private fun save(notes: List<CaseNote>) {
        val array = JSONArray()
        notes.forEach { note ->
            array.put(JSONObject().put("id", note.id).put("title", note.title).put("body", note.body).put("createdAt", note.createdAt))
        }
        prefs.edit().putString("items", array.toString()).apply()
    }
}

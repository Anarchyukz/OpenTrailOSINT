package uk.co.opentrail.osint

import android.content.Context
import android.net.Uri
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import java.text.DateFormat
import java.util.Date

object PdfReportExporter {
    fun write(context: Context, uri: Uri, items: List<EvidenceItem>, notes: List<CaseNote>) {
        val document = PdfDocument()
        val titlePaint = Paint().apply { textSize = 20f; isFakeBoldText = true }
        val headingPaint = Paint().apply { textSize = 13f; isFakeBoldText = true }
        val bodyPaint = Paint().apply { textSize = 10f }
        val mutedPaint = Paint().apply { textSize = 9f; color = android.graphics.Color.DKGRAY }
        val pageWidth = 595
        val pageHeight = 842
        val margin = 42f
        var pageNumber = 0
        var page: PdfDocument.Page? = null
        var canvas: android.graphics.Canvas? = null
        var y = 0f

        fun newPage() {
            page?.let { document.finishPage(it) }
            pageNumber++
            page = document.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
            canvas = page!!.canvas
            y = 48f
            if (pageNumber == 1) {
                canvas!!.drawText("OpenTrail OSINT — Investigation Report", margin, y, titlePaint)
                y += 24f
                canvas!!.drawText("Generated: ${DateFormat.getDateTimeInstance().format(Date())}", margin, y, mutedPaint)
                y += 28f
            } else {
                canvas!!.drawText("OpenTrail OSINT — continued", margin, y, headingPaint)
                y += 24f
            }
        }
        fun line(text: String, paint: Paint = bodyPaint) {
            val maxWidth = pageWidth - margin * 2
            val words = text.split(Regex("\\s+"))
            var current = ""
            for (word in words) {
                val candidate = if (current.isEmpty()) word else "$current $word"
                if (paint.measureText(candidate) > maxWidth && current.isNotEmpty()) {
                    if (y > pageHeight - 52) newPage()
                    canvas!!.drawText(current, margin, y, paint); y += 14f
                    current = word
                } else current = candidate
            }
            if (y > pageHeight - 52) newPage()
            canvas!!.drawText(current, margin, y, paint); y += 14f
        }
        newPage()
        line("EVIDENCE", headingPaint)
        if (items.isEmpty()) line("No evidence has been saved.")
        items.sortedBy { it.capturedAt }.forEachIndexed { index, item ->
            y += 7f
            line("${index + 1}. ${item.tool} — ${item.query}", headingPaint)
            line("Captured: ${DateFormat.getDateTimeInstance().format(Date(item.capturedAt))}", mutedPaint)
            line("Source: ${item.source}")
            if (item.sourceUrl.isNotBlank()) line("Reference: ${item.sourceUrl}", mutedPaint)
            item.result.lines().forEach { line(it) }
        }
        y += 12f
        line("CASE NOTES", headingPaint)
        if (notes.isEmpty()) line("No case notes have been saved.")
        notes.forEach { note ->
            y += 5f
            line(note.title, headingPaint)
            line("Created: ${DateFormat.getDateTimeInstance().format(Date(note.createdAt))}", mutedPaint)
            note.body.lines().forEach { line(it) }
        }
        page?.let { document.finishPage(it) }
        try {
            context.contentResolver.openOutputStream(uri)?.use { document.writeTo(it) }
                ?: error("Could not open the selected document location.")
        } finally {
            document.close()
        }
    }
}

package uk.co.opentrail.osint

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { OpenTrailApp() }
    }
}

private enum class Section(val label: String) {
    HOME("Home"), RECON("Recon"), IDENTITY("Identity"), UTILITIES("Tools"), CASES("Cases"), EVIDENCE("Evidence")
}
private val reconTools = listOf("DNS lookup", "Domain RDAP", "IP intelligence", "Certificate transparency", "URL inspection", "TLS certificate")
private val identityTools = listOf("Username check", "Email analysis")
private val utilityTools = listOf("SHA-256", "SHA-1", "MD5", "Base64 encode", "Base64 decode", "URL encode", "URL decode")

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun OpenTrailApp() {
    val context = LocalContext.current
    val store = remember { CaseStore(context) }
    val evidenceStore = remember { EvidenceStore(context) }
    val scope = rememberCoroutineScope()
    var section by remember { mutableStateOf(Section.HOME) }
    var selectedTool by remember { mutableStateOf("DNS lookup") }
    var query by remember { mutableStateOf("") }
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var caseTitle by remember { mutableStateOf("") }
    var caseBody by remember { mutableStateOf("") }
    var cases by remember { mutableStateOf(store.all()) }
    var evidence by remember { mutableStateOf(evidenceStore.all()) }
    val reportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pdf")) { uri ->
        if (uri != null) {
            runCatching { PdfReportExporter.write(context, uri, evidenceStore.all(), store.all()) }
                .onSuccess { output = "PDF report exported successfully." }
                .onFailure { output = "Report export failed: ${it.message}" }
        }
    }

    MaterialTheme(colorScheme = darkColorScheme(
        primary = androidx.compose.ui.graphics.Color(0xFFFFB74D),
        secondary = androidx.compose.ui.graphics.Color(0xFF80CBC4),
        background = androidx.compose.ui.graphics.Color(0xFF0B1016),
        surface = androidx.compose.ui.graphics.Color(0xFF141D27),
        surfaceVariant = androidx.compose.ui.graphics.Color(0xFF202B37)
    )) {
        Scaffold(
            topBar = {
                TopAppBar(title = {
                    Column {
                        Text("OpenTrail", fontWeight = FontWeight.Bold)
                        Text("OSINT WORKSPACE  •  PRIVATE BY DESIGN", style = MaterialTheme.typography.labelSmall)
                    }
                }, colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background))
            },
            bottomBar = {
                NavigationBar {
                    Section.entries.forEach { item ->
                        NavigationBarItem(selected = section == item, onClick = { section = item; output = "" },
                            icon = { Text(item.label.take(1)) }, label = { Text(item.label) })
                    }
                }
            }
        ) { padding ->
            Column(Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)) {
                when (section) {
                    Section.HOME -> {
                        Text("Investigation workspace", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                        Text("A native toolkit for lawful public-source research. Offline analysis and online public-source lookups.")
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            StatusCard("LOCAL", "Hashes • encoding", Modifier.weight(1f))
                            StatusCard("ONLINE", "DNS • RDAP • TLS", Modifier.weight(1f))
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            StatusCard("CASES", "${cases.size} notes", Modifier.weight(1f))
                            StatusCard("EVIDENCE", "${evidence.size} saved findings", Modifier.weight(1f))
                        }
                        Text("RESEARCH MODULES", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.secondary)
                        ModuleCard("Domain reconnaissance", "DNS, registration records, certificate transparency and TLS") { section = Section.RECON; selectedTool = "DNS lookup" }
                        ModuleCard("Identity research", "Public GitHub profile checks and email-domain analysis") { section = Section.IDENTITY; selectedTool = "Username check" }
                        ModuleCard("Local utilities", "Hashes, Base64 and URL encoding") { section = Section.UTILITIES; selectedTool = "SHA-256" }
                        ModuleCard("Evidence locker", "Saved findings with capture times and source references") { section = Section.EVIDENCE }
                        ModuleCard("Case notebook", "Local investigation notes and PDF reporting") { section = Section.CASES }
                        Text("No account • No analytics • No paid API keys", style = MaterialTheme.typography.labelMedium)
                    }
                    Section.RECON -> {
                        SectionHeading("Reconnaissance", "Native DNS and public registration lookups")
                        ToolPicker(reconTools, selectedTool) { selectedTool = it; output = "" }
                        ToolRunner(selectedTool, query, { query = it }, output, busy,
                            onRun = { runTool(selectedTool, query, { busy = it }, { output = it }, scope) },
                            onCopy = { copyToClipboard(context, output) },
                            onSave = { evidenceStore.add(selectedTool, query, output); evidence = evidenceStore.all(); output = "Finding saved to Evidence Locker." })
                    }
                    Section.IDENTITY -> {
                        SectionHeading("Identity research", "Limited to public profile and domain information")
                        ToolPicker(identityTools, selectedTool) { selectedTool = it; output = "" }
                        ToolRunner(selectedTool, query, { query = it }, output, busy,
                            onRun = { runTool(selectedTool, query, { busy = it }, { output = it }, scope) },
                            onCopy = { copyToClipboard(context, output) },
                            onSave = { evidenceStore.add(selectedTool, query, output); evidence = evidenceStore.all(); output = "Finding saved to Evidence Locker." })
                        Text("A username match is not proof of identity. Email checks do not verify mailbox ownership or expose private account data.", style = MaterialTheme.typography.bodySmall)
                    }
                    Section.UTILITIES -> {
                        SectionHeading("Offline utilities", "These operations run locally on your device")
                        ToolPicker(utilityTools, selectedTool) { selectedTool = it; output = "" }
                        ToolRunner(selectedTool, query, { query = it }, output, busy,
                            onRun = { runTool(selectedTool, query, { busy = it }, { output = it }, scope) },
                            onCopy = { copyToClipboard(context, output) },
                            onSave = { evidenceStore.add(selectedTool, query, output); evidence = evidenceStore.all(); output = "Finding saved to Evidence Locker." })
                    }
                    Section.CASES -> {
                        SectionHeading("Case notebook", "Notes are stored locally on this device")
                        OutlinedTextField(value = caseTitle, onValueChange = { caseTitle = it }, modifier = Modifier.fillMaxWidth(), label = { Text("Case or note title") }, singleLine = true)
                        OutlinedTextField(value = caseBody, onValueChange = { caseBody = it }, modifier = Modifier.fillMaxWidth(), label = { Text("Observation / evidence note") }, minLines = 3)
                        Button(enabled = caseTitle.isNotBlank() && caseBody.isNotBlank(), onClick = {
                            store.add(caseTitle, caseBody); cases = store.all(); caseTitle = ""; caseBody = ""
                        }, modifier = Modifier.fillMaxWidth()) { Text("Save local note") }
                        Button(onClick = { reportLauncher.launch("OpenTrail-investigation-report.pdf") }, modifier = Modifier.fillMaxWidth()) {
                            Text("Export investigation PDF")
                        }
                        if (cases.isEmpty()) Text("No case notes yet.")
                        cases.forEach { note ->
                            Card(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(note.title, fontWeight = FontWeight.Bold)
                                    Text(note.body)
                                    Text(DateFormat.getDateTimeInstance().format(Date(note.createdAt)), style = MaterialTheme.typography.labelSmall)
                                    TextButton(onClick = { store.delete(note.id); cases = store.all() }) { Text("Delete note") }
                                }
                            }
                        }
                    }
                    Section.EVIDENCE -> {
                        SectionHeading("Evidence locker", "Saved results, capture timestamps and source references")
                        Button(onClick = { reportLauncher.launch("OpenTrail-investigation-report.pdf") }, modifier = Modifier.fillMaxWidth()) {
                            Text("Export all evidence and case notes to PDF")
                        }
                        if (evidence.isEmpty()) Text("No evidence saved yet. Run a lookup and choose Save finding.")
                        evidence.forEach { item ->
                            Card(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(item.tool, fontWeight = FontWeight.Bold)
                                    Text("Query: ${item.query}")
                                    Text("Captured: ${DateFormat.getDateTimeInstance().format(Date(item.capturedAt))}", style = MaterialTheme.typography.labelSmall)
                                    Text("Source: ${item.source}", style = MaterialTheme.typography.bodySmall)
                                    if (item.sourceUrl.isNotBlank()) Text(item.sourceUrl, style = MaterialTheme.typography.bodySmall)
                                    Text(item.result, style = MaterialTheme.typography.bodySmall)
                                    Row {
                                        TextButton(onClick = { copyToClipboard(context, item.result) }) { Text("Copy") }
                                        TextButton(onClick = { evidenceStore.delete(item.id); evidence = evidenceStore.all() }) { Text("Delete") }
                                    }
                                }
                            }
                        }
                    }
                }
                HorizontalDivider()
                Text("Responsible use", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                Text("Use public information lawfully and investigate only systems you are authorised to assess. Public records can be incomplete or outdated. OpenTrail does not access private accounts.", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
private fun StatusCard(label: String, detail: String, modifier: Modifier = Modifier) {
    Card(modifier) { Column(Modifier.padding(12.dp)) {
        Text(label, color = MaterialTheme.colorScheme.secondary, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
        Text(detail, style = MaterialTheme.typography.bodySmall)
    } }
}
@Composable
private fun ModuleCard(title: String, description: String, onClick: () -> Unit) {
    Card(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, fontWeight = FontWeight.Bold); Text(description, style = MaterialTheme.typography.bodySmall)
        }
    }
}
@Composable
private fun SectionHeading(title: String, subtitle: String) {
    Text(title, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
    Text(subtitle, style = MaterialTheme.typography.bodyMedium)
}
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ToolPicker(tools: List<String>, selected: String, onSelect: (String) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = !expanded }) {
        OutlinedTextField(value = selected, onValueChange = {}, readOnly = true, label = { Text("Select tool") },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded) }, modifier = Modifier.menuAnchor().fillMaxWidth())
        ExposedDropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            tools.forEach { tool -> DropdownMenuItem(text = { Text(tool) }, onClick = { onSelect(tool); expanded = false }) }
        }
    }
}
@Composable
private fun ToolRunner(
    tool: String, query: String, onQuery: (String) -> Unit, output: String, busy: Boolean,
    onRun: () -> Unit, onCopy: () -> Unit, onSave: () -> Unit
) {
    val local = tool in utilityTools
    OutlinedTextField(value = query, onValueChange = onQuery, modifier = Modifier.fillMaxWidth(),
        label = { Text(inputHint(tool)) },
        minLines = if (tool.contains("encode") || tool.contains("decode") || tool.startsWith("SHA") || tool == "MD5") 3 else 1)
    Button(onClick = onRun, enabled = !busy && query.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
        Text(if (busy) "Working…" else if (local) "Run locally" else "Run lookup")
    }
    if (output.isNotBlank()) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("RESULT", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.secondary)
                Text(output, style = MaterialTheme.typography.bodyMedium)
                OutlinedButton(onClick = onCopy, modifier = Modifier.fillMaxWidth()) { Text("Copy result") }
                OutlinedButton(onClick = onSave, modifier = Modifier.fillMaxWidth()) { Text("Save finding to Evidence Locker") }
            }
        }
    }
}
private fun inputHint(tool: String): String = when (tool) {
    "DNS lookup", "Domain RDAP", "Certificate transparency" -> "example.com"
    "IP intelligence" -> "Public IPv4 or IPv6 address"
    "URL inspection", "TLS certificate" -> "https://example.com"
    "Username check" -> "Public GitHub username"
    "Email analysis" -> "name@example.com"
    else -> "Enter text"
}
private fun runTool(tool: String, query: String, setBusy: (Boolean) -> Unit, setOutput: (String) -> Unit,
    scope: kotlinx.coroutines.CoroutineScope) {
    setBusy(true)
    scope.launch {
        val result = withContext(Dispatchers.IO) {
            runCatching { ReconEngine.run(tool, query) }.getOrElse { "Lookup failed: ${it.message ?: "Unknown error"}" }
        }
        setOutput(result); setBusy(false)
    }
}
private fun copyToClipboard(context: Context, value: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText("OpenTrail result", value))
}

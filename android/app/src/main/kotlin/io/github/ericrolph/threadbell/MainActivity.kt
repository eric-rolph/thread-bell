package io.github.ericrolph.threadbell

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        intent?.data?.let { uri ->
            if (uri.scheme == "threadbell" && uri.host == "pair") {
                val h = uri.getQueryParameter("host") ?: TrackerClient.hostUrl(this)
                val t = uri.getQueryParameter("token") ?: TrackerClient.token(this)
                TrackerClient.savePairing(this, h, t)
            }
        }
        setContent {
            MaterialTheme(
                colorScheme = lightColorScheme(primary = Color(0xFF0E6F56))
            ) {
                ThreadBellScreen()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ThreadBellScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var tab by remember { mutableIntStateOf(0) }
    var output by remember { mutableStateOf<JSONObject?>(null) }
    var selectedThread by remember { mutableStateOf<JSONObject?>(null) }
    var filterProv by remember { mutableStateOf("all") }
    var host by remember { mutableStateOf(TrackerClient.hostUrl(ctx)) }
    var token by remember { mutableStateOf(TrackerClient.token(ctx)) }
    var status by remember { mutableStateOf("Tap Sync to connect to desktop host") }

    fun sync() {
        scope.launch {
            status = "Syncing…"
            val res = TrackerClient.syncOnce(ctx)
            output = res
            status = if (res != null) "Synced" else "Host unreachable or unauthorized"
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            sync()
            kotlinx.coroutines.delay(5000)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Thread Bell") },
                actions = { TextButton(onClick = { sync() }) { Text("Sync") } }
            )
        },
        bottomBar = {
            NavigationBar {
                listOf("Live", "Metadata", "Alerts", "Settings").forEachIndexed { idx, label ->
                    NavigationBarItem(
                        selected = tab == idx,
                        onClick = { tab = idx },
                        icon = { Text(label.take(1)) },
                        label = { Text(label) }
                    )
                }
            }
        }
    ) { pad ->
        Column(Modifier.padding(pad).padding(16.dp).fillMaxSize()) {
            when (tab) {
                0 -> {
                    val threads = output?.optJSONArray("threads")?.let { arr ->
                        List(arr.length()) { arr.getJSONObject(it) }
                    }.orEmpty().filter { filterProv == "all" || it.optString("provider") == filterProv }
                    Text(status, style = MaterialTheme.typography.bodySmall)
                    output?.optJSONObject("health")?.let { h ->
                        Spacer(Modifier.height(6.dp))
                        val score = h.optInt("score", 100)
                        val hStatus = h.optString("status", "healthy")
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = when (hStatus) {
                                    "critical" -> Color(0xFFFDECEB)
                                    "degraded" -> Color(0xFFFEF6E4)
                                    else -> Color(0xFFE9F6F1)
                                }
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                "Fleet Health $score/100 (${hStatus.uppercase()}) · ${h.optString("headline")}",
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    }
                    output?.optJSONObject("forensics")?.let { f ->
                        Spacer(Modifier.height(6.dp))
                        val optSet = f.optInt("opt_outs_set", 0)
                        val optTot = f.optInt("opt_outs_total", 5)
                        val ufClean = f.optBoolean("umber_finch_clean", true)
                        val beacons = f.optInt("total_beacons", 0)
                        val activeTrackers = f.optInt("active_trackers_count", 0)
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = if (!ufClean || activeTrackers > 0) Color(0xFFFDECEB)
                                else if (optSet < optTot) Color(0xFFFEF6E4)
                                else Color(0xFFE9F6F1)
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(Modifier.padding(10.dp)) {
                                Text(
                                    "Privacy Audit · Umber Finch: ${if (ufClean) "CLEAN" else "FOUND"}",
                                    style = MaterialTheme.typography.labelLarge
                                )
                                Text(
                                    "Opt-outs $optSet/$optTot · $beacons beacons · $activeTrackers active cloaked trackers",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                    output?.optJSONObject("pulse")?.takeIf { it.optBoolean("enabled", true) }?.let { p ->
                        Spacer(Modifier.height(6.dp))
                        val elev = p.optInt("elevated_count", 0)
                        val spikes = p.optInt("spike_count", 0)
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = if (spikes > 0) Color(0xFFFDECEB)
                                else if (elev > 0) Color(0xFFFEF6E4)
                                else Color(0xFFE9F6F1)
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                "Global Pulse (NerfCheck) · " + when {
                                    spikes > 0 -> "$spikes nerf spike(s) active"
                                    elev > 0 -> "$elev elevated model(s)"
                                    else -> "All monitored models calm"
                                },
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    }
                    output?.optJSONObject("xray")?.takeIf {
                        it.optInt("total_hidden_tokens", 0) > 0 || it.optInt("interference_count", 0) > 0
                    }?.let { x ->
                        Spacer(Modifier.height(6.dp))
                        val hidK = x.optInt("total_hidden_tokens", 0) / 1000
                        val intCnt = x.optInt("interference_count", 0)
                        val burn = x.optInt("token_burn_threads", 0)
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = if (intCnt > 0 || burn > 0) Color(0xFFFEF6E4) else Color(0xFFFAE8FF)
                            ),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                "Hidden Context X-Ray · ~${hidK}k tok · $intCnt interference · $burn burn",
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("all" to "All", "codex" to "Codex", "claude" to "Claude", "antigravity" to "AGY").forEach { (k, lbl) ->
                            FilterChip(selected = filterProv == k, onClick = { filterProv = k }, label = { Text(lbl) })
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(threads) { t ->
                            Card(onClick = { selectedThread = t; tab = 1 }, modifier = Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp)) {
                                    Text("${t.optString("provider").uppercase()} · ${t.optString("verdict", t.optString("phase"))}",
                                        color = if (t.optString("phase") == "stuck") Color(0xFFB42318) else MaterialTheme.colorScheme.primary)
                                    Text(t.optString("model", t.optString("provider")), style = MaterialTheme.typography.titleMedium)
                                    t.optJSONObject("stuck_diagnosis")?.let { diag ->
                                        Text(diag.optString("summary"), style = MaterialTheme.typography.bodySmall, color = Color(0xFF925C00))
                                    }
                                    Text(t.optString("title"), maxLines = 1)
                                    Text(t.optString("short_id"), fontFamily = FontFamily.Monospace)
                                }
                            }
                        }
                    }
                }
                1 -> {
                    val t = selectedThread
                    if (t == null) {
                        Text("Select a thread from Live to view metadata rows.")
                    } else {
                        Text(t.optString("title"), style = MaterialTheme.typography.titleMedium)
                        Text(t.optString("thread_id"), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                        Spacer(Modifier.height(8.dp))
                        val resps = t.optJSONArray("recent_responses")?.let { arr ->
                            List(arr.length()) { arr.getJSONObject(it) }
                        }.orEmpty()
                        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            items(resps) { r ->
                                Card(Modifier.fillMaxWidth()) {
                                    Column(Modifier.padding(12.dp)) {
                                        Text("${r.optString("response_model", r.optString("provider"))} · ${r.optString("status_badge")}")
                                        val rows = r.optJSONArray("rows")
                                        if (rows != null) {
                                            for (i in 0 until rows.length()) {
                                                val row = rows.getJSONObject(i)
                                                Text("${row.optString("key")}: ${row.optString("value")}", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                2 -> {
                    val alerts = output?.optJSONArray("alerts")?.let { arr ->
                        List(arr.length()) { arr.getJSONObject(it) }
                    }.orEmpty()
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(alerts) { a ->
                            Card(Modifier.fillMaxWidth()) {
                                Column(Modifier.padding(12.dp)) {
                                    val synth = if (a.optBoolean("is_synthetic", false)) " [SYNTHETIC TEST]" else ""
                                    Text("${a.optString("provider")} · ${a.optString("kind")}$synth", style = MaterialTheme.typography.titleSmall)
                                    Text(a.optString("detail"))
                                    a.optJSONObject("evidence")?.let { ev ->
                                        Spacer(Modifier.height(4.dp))
                                        Text(
                                            "Rule: ${ev.optString("rule")}\nMeasured: ${ev.optString("measured")}\nSource: ${ev.optString("source")}",
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodySmall
                                        )
                                        Text(ev.optString("recommended_action"), style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }
                    }
                }
                else -> {
                    OutlinedTextField(host, { host = it }, label = { Text("Desktop Host URL") }, modifier = Modifier.fillMaxWidth())
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(token, { token = it }, label = { Text("Bearer Pairing Token") }, modifier = Modifier.fillMaxWidth())
                    Spacer(Modifier.height(12.dp))
                    Button(onClick = { TrackerClient.savePairing(ctx, host, token); sync() }) {
                        Text("Save & Sync")
                    }
                }
            }
        }
    }
}

package app.cvemonitor.ui

import android.Manifest
import android.app.Application
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import app.cvemonitor.CveApp
import app.cvemonitor.data.Advisory
import app.cvemonitor.data.Cve
import app.cvemonitor.data.Feed
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val repo = (app as CveApp).repository
    val refreshing = MutableStateFlow(false)
    val message = MutableStateFlow<String?>(null)
    val onlyWatchlist = MutableStateFlow(false)

    val terms = repo.terms.map { list -> list.map { it.term } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val items = combine(repo.cves, terms, onlyWatchlist) { all, t, only ->
        if (only) all.filter { it.matches(t) } else all
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val advisories = combine(repo.advisories, terms, onlyWatchlist) { all, t, only ->
        if (only) all.filter { it.matches(t) } else all
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val feeds = repo.feeds.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    fun addFeed(url: String) = viewModelScope.launch { if (url.startsWith("http")) repo.addFeed(url) }
    fun removeFeed(url: String) = viewModelScope.launch { repo.removeFeed(url) }

    fun refresh() = viewModelScope.launch {
        refreshing.value = true
        message.value = try {
            "${repo.refresh(notify = false)} nieuwe CVE's"
        } catch (e: Exception) {
            "Verversen mislukt: ${e.message}"
        }
        refreshing.value = false
    }

    fun addTerm(term: String) = viewModelScope.launch { if (term.isNotBlank()) repo.addTerm(term) }
    fun removeTerm(term: String) = viewModelScope.launch { repo.removeTerm(term) }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme { Screen() } }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Screen(vm: MainViewModel = viewModel()) {
    val items by vm.items.collectAsStateWithLifecycle()
    val advisories by vm.advisories.collectAsStateWithLifecycle()
    val feeds by vm.feeds.collectAsStateWithLifecycle()
    val terms by vm.terms.collectAsStateWithLifecycle()
    val refreshing by vm.refreshing.collectAsStateWithLifecycle()
    val message by vm.message.collectAsStateWithLifecycle()
    val only by vm.onlyWatchlist.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    var showWatchlist by remember { mutableStateOf(false) }
    var showFeeds by remember { mutableStateOf(false) }
    var tab by remember { mutableIntStateOf(0) }
    val uriHandler = LocalUriHandler.current

    val permission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {}
    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= 33) permission.launch(Manifest.permission.POST_NOTIFICATIONS)
        vm.refresh()
    }
    LaunchedEffect(message) {
        message?.let { snackbar.showSnackbar(it); vm.message.value = null }
    }

    Scaffold(snackbarHost = { SnackbarHost(snackbar) }) { padding ->
        Column(Modifier.padding(padding).padding(horizontal = 12.dp)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = only, onClick = { vm.onlyWatchlist.value = !only }, label = { Text("Watchlist-filter") })
                FilterChip(selected = false, onClick = { showWatchlist = true }, label = { Text("Watchlist (${terms.size})") })
                FilterChip(selected = false, onClick = { showFeeds = true }, label = { Text("Feeds (${feeds.size})") })
            }
            TabRow(selectedTabIndex = tab) {
                Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("CVE's (${items.size})") })
                Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Advisories (${advisories.size})") })
            }
            PullToRefreshBox(isRefreshing = refreshing, onRefresh = { vm.refresh() }, modifier = Modifier.fillMaxSize()) {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (tab == 0) {
                        items(items, key = { it.id }) { CveCard(it, it.matches(terms)) }
                    } else {
                        items(advisories, key = { it.link }) {
                            AdvisoryCard(it, it.matches(terms)) { uriHandler.openUri(it.link) }
                        }
                    }
                }
            }
        }
    }

    if (showWatchlist) WatchlistDialog(terms, vm::addTerm, vm::removeTerm) { showWatchlist = false }
    if (showFeeds) FeedsDialog(feeds, vm::addFeed, vm::removeFeed) { showFeeds = false }
}

@Composable
private fun AdvisoryCard(advisory: Advisory, watched: Boolean, onOpen: () -> Unit) {
    Card(Modifier.fillMaxWidth().clickable(onClick = onOpen)) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(advisory.title, style = MaterialTheme.typography.titleSmall)
            Text(
                listOfNotNull(advisory.source, if (watched) "watchlist" else null).joinToString(" · "),
                style = MaterialTheme.typography.labelLarge,
            )
            if (advisory.summary.isNotBlank()) Text(advisory.summary, maxLines = 3, style = MaterialTheme.typography.bodySmall)
            Text(DateFormat.getDateInstance().format(Date(advisory.published)), style = MaterialTheme.typography.labelSmall)
        }
    }
}

@Composable
private fun FeedsDialog(
    feeds: List<Feed>,
    onAdd: (String) -> Unit,
    onRemove: (String) -> Unit,
    onClose: () -> Unit,
) {
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onClose,
        confirmButton = { TextButton(onClick = onClose) { Text("Sluiten") } },
        title = { Text("RSS/Atom-feeds") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row {
                    OutlinedTextField(text, { text = it }, Modifier.weight(1f), singleLine = true, label = { Text("Feed-URL (https://...)") })
                    TextButton(onClick = { onAdd(text); text = "" }) { Text("Voeg toe") }
                }
                feeds.forEach { feed ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(feed.name, Modifier.weight(1f))
                        TextButton(onClick = { onRemove(feed.url) }) { Text("Verwijder") }
                    }
                }
            }
        },
    )
}

@Composable
private fun CveCard(cve: Cve, watched: Boolean) {
    val color = when {
        cve.severity == "CRITICAL" -> Color(0xFFB71C1C)
        cve.severity == "HIGH" -> Color(0xFFE65100)
        else -> Color.Gray
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(cve.id, style = MaterialTheme.typography.titleMedium)
            val tags = buildList {
                add("${cve.severity}${cve.cvss?.let { " $it" } ?: ""}")
                if (cve.kev) add("KEV")
                cve.epss?.let { add("EPSS ${(it * 100).toInt()}%") }
                if (watched) add("watchlist")
            }
            Text(tags.joinToString(" · "), color = color, style = MaterialTheme.typography.labelLarge)
            Text(cve.description, maxLines = 4, style = MaterialTheme.typography.bodySmall)
            Text(DateFormat.getDateInstance().format(Date(cve.published)), style = MaterialTheme.typography.labelSmall)
        }
    }
}

@Composable
private fun WatchlistDialog(
    terms: List<String>,
    onAdd: (String) -> Unit,
    onRemove: (String) -> Unit,
    onClose: () -> Unit,
) {
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onClose,
        confirmButton = { TextButton(onClick = onClose) { Text("Sluiten") } },
        title = { Text("Watchlist") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row {
                    OutlinedTextField(text, { text = it }, Modifier.weight(1f), singleLine = true, label = { Text("Software of vendor") })
                    TextButton(onClick = { onAdd(text); text = "" }) { Text("Voeg toe") }
                }
                terms.forEach { term ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(term)
                        TextButton(onClick = { onRemove(term) }) { Text("Verwijder") }
                    }
                }
            }
        },
    )
}

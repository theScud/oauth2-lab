package com.oauthlab.demo.shared

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.IOException

enum class Kind { INFO, SUCCESS, FAILURE, ATTACK }

data class LogEntry(val id: Long, val title: String, val detail: String, val kind: Kind)

/** The numbered list of steps each screen shows under "Flow log". */
class FlowLog {
    val entries = mutableStateListOf<LogEntry>()
    private var nextId = 0L

    fun add(title: String, detail: String = "", kind: Kind = Kind.INFO) {
        entries.add(LogEntry(nextId++, title, detail, kind))
    }

    fun clear() = entries.clear()

    /** Sends a request; on a network failure, logs it and returns null. */
    suspend fun send(
        url: String,
        method: String = "GET",
        form: List<Pair<String, String>>? = null,
        headers: Map<String, String> = emptyMap(),
    ): HttpResponse? = try {
        LabHttp.send(url, method, form, headers)
    } catch (e: IOException) {
        add(
            "Network error",
            "$e\n\nHosted lab: the servers sleep when idle, so the first request can take ~50 s. Try again.\n" +
                "Local lab: is `npm start` running, and did you run `adb reverse`?",
            Kind.FAILURE,
        )
        null
    }
}

fun LazyListScope.flowLogItems(log: FlowLog, placeholder: String) {
    item {
        Row(Modifier.fillMaxWidth().padding(top = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Flow log", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
            TextButton(onClick = { log.clear() }) { Text("Clear") }
        }
        if (log.entries.isEmpty()) Text(placeholder, color = Color.Gray)
    }
    itemsIndexed(log.entries, key = { _, entry -> entry.id }) { index, entry ->
        Column(Modifier.padding(vertical = 6.dp)) {
            Text(
                "${index + 1}. ${entry.title}",
                fontWeight = FontWeight.Bold,
                color = when (entry.kind) {
                    Kind.INFO -> Color.Unspecified
                    Kind.SUCCESS -> Color(0xFF2E7D32)
                    Kind.FAILURE -> Color(0xFFC62828)
                    Kind.ATTACK -> Color(0xFF6A1B9A)
                },
            )
            if (entry.detail.isNotEmpty()) {
                SelectionContainer {
                    Text(entry.detail, fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.sp)
                }
            }
        }
    }
}

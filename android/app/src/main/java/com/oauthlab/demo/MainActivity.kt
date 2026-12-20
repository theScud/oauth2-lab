package com.oauthlab.demo

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Person
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.oauthlab.demo.dpop.DPoPScreen
import com.oauthlab.demo.passkey.PasskeyScreen
import com.oauthlab.demo.pkce.PkceScreen
import com.oauthlab.demo.shared.AuthCallback

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleRedirect(intent)
        setContent { MaterialTheme { LabApp() } }
    }

    // launchMode="singleTask": the browser's redirect to com.oauthlab.demo:/callback
    // brings this activity back to the front, closing the Custom Tab, and lands here.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleRedirect(intent)
    }

    private fun handleRedirect(intent: Intent?) {
        val uri = intent?.data ?: return
        if (uri.scheme == LabConfig.CALLBACK_SCHEME) AuthCallback.deliver(uri)
    }
}

@Composable
private fun LabApp() {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(tab == 0, { tab = 0 }, { Icon(Icons.Filled.Lock, null) }, label = { Text("PKCE") })
                NavigationBarItem(tab == 1, { tab = 1 }, { Icon(Icons.Filled.Edit, null) }, label = { Text("DPoP") })
                NavigationBarItem(tab == 2, { tab = 2 }, { Icon(Icons.Filled.Person, null) }, label = { Text("Passkey") })
            }
        },
    ) { padding ->
        val modifier = Modifier.padding(padding)
        when (tab) {
            0 -> PkceScreen(modifier)
            1 -> DPoPScreen(modifier)
            else -> PasskeyScreen(modifier)
        }
    }
}

/** A scrolling page with a title, shared by the three screens. */
@Composable
fun LabPage(title: String, modifier: Modifier, content: LazyListScope.() -> Unit) {
    LazyColumn(
        modifier = modifier,
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        item { Text(title, style = MaterialTheme.typography.headlineMedium) }
        content()
    }
}

fun LazyListScope.section(title: String, footer: String? = null, content: @Composable () -> Unit) {
    item {
        Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(top = 16.dp))
        content()
        if (footer != null) Text(footer, style = MaterialTheme.typography.bodySmall, color = Color.Gray)
    }
}

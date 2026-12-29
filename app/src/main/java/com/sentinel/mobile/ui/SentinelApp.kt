package com.sentinel.mobile.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.sentinel.mobile.data.BluetoothMonitor
import com.sentinel.mobile.data.NetworkMonitor
import com.sentinel.mobile.data.SentinelEvent
import com.sentinel.mobile.data.Severity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SentinelApp() {
    val context = LocalContext.current
    val networkMonitor = remember { NetworkMonitor(context) }
    val bluetoothMonitor = remember { BluetoothMonitor(context) }
    var refresh by remember { mutableIntStateOf(0) }
    val (transport, connected) = remember(refresh) { networkMonitor.snapshot() }
    val bluetooth = remember(refresh) { bluetoothMonitor.stateLabel() }
    val events = remember {
        listOf(
            SentinelEvent(title = "Monitoramento iniciado", detail = "O Sentinel está consultando apenas dados expostos pelas APIs do Android.", severity = Severity.INFO),
            SentinelEvent(title = "Firewall ainda não ativo", detail = "O mecanismo de encaminhamento de pacotes precisa ser concluído antes de bloquear tráfego com segurança.", severity = Severity.ATTENTION)
        )
    }

    val permission = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) Manifest.permission.BLUETOOTH_CONNECT else null
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { refresh++ }

    MaterialTheme(colorScheme = darkColorScheme(
        primary = androidx.compose.ui.graphics.Color(0xFF55D6BE),
        secondary = androidx.compose.ui.graphics.Color(0xFF8BA9FF),
        background = androidx.compose.ui.graphics.Color(0xFF0B1118),
        surface = androidx.compose.ui.graphics.Color(0xFF121C26)
    )) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.background,
            topBar = {
                TopAppBar(
                    title = { Column { Text("SENTINEL", style = MaterialTheme.typography.titleLarge); Text("MOBILE SECURITY", style = MaterialTheme.typography.labelSmall) } },
                    actions = { IconButton(onClick = { refresh++ }) { Icon(Icons.Default.Refresh, contentDescription = "Atualizar") } },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background)
                )
            }
        ) { padding ->
            LazyColumn(
                modifier = Modifier.fillMaxSize().padding(padding),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                                Spacer(Modifier.width(8.dp))
                                Text("CENTRAL DE SEGURANÇA", style = MaterialTheme.typography.labelLarge)
                            }
                            Text("Dispositivo monitorado", style = MaterialTheme.typography.headlineSmall)
                            Text("Status informativo. Nenhuma proteção total é prometida.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                            LinearProgressIndicator(progress = { if (connected) 0.72f else 0.25f }, modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
                item { SectionTitle("CONECTIVIDADE") }
                item {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        StatusCard("Rede", transport, connected, Modifier.weight(1f))
                        StatusCard("Bluetooth", bluetooth, bluetooth == "Ligado", Modifier.weight(1f))
                    }
                }
                item { SectionTitle("FIREWALL LOCAL") }
                item {
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Default.Security, contentDescription = null)
                                Spacer(Modifier.width(8.dp))
                                Text("Mecanismo em preparação")
                                Spacer(Modifier.weight(1f))
                                AssistChip(onClick = {}, label = { Text("Inativo") })
                            }
                            Text("A interface e o modelo de regras estão preparados. O encaminhamento/filtragem de pacotes ainda não está implementado; por segurança, o app não cria uma VPN que possa interromper sua internet.")
                        }
                    }
                }
                item { SectionTitle("EVENTOS RECENTES") }
                items(events) { event ->
                    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
                            Icon(
                                if (event.severity == Severity.ATTENTION) Icons.Default.WarningAmber else Icons.Default.Info,
                                contentDescription = null,
                                tint = if (event.severity == Severity.ATTENTION) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary
                            )
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(event.title, style = MaterialTheme.typography.titleSmall)
                                Text(event.detail, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                Text(SimpleDateFormat("dd/MM HH:mm", Locale.getDefault()).format(Date(event.timestamp)), style = MaterialTheme.typography.labelSmall)
                            }
                        }
                    }
                }
                item {
                    OutlinedButton(
                        onClick = {
                            if (permission != null && ContextCompat.checkSelfPermission(context, permission) != PackageManager.PERMISSION_GRANTED) {
                                permissionLauncher.launch(permission)
                            } else refresh++
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Icon(Icons.Default.Bluetooth, contentDescription = null); Spacer(Modifier.width(8.dp)); Text("Atualizar / conceder acesso Bluetooth") }
                }
                item {
                    Text("Privacidade: os dados desta tela são consultados localmente. O MVP não envia telemetria.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

@Composable
private fun SectionTitle(value: String) {
    Text(value, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
}

@Composable
private fun StatusCard(title: String, value: String, active: Boolean, modifier: Modifier = Modifier) {
    Card(modifier, colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.labelMedium)
            Text(value, style = MaterialTheme.typography.titleMedium)
            Text(if (active) "Disponível" else "Sem confirmação", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

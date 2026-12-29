package com.sentinel.mobile.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

class NetworkMonitor(context: Context) {
    private val manager = context.getSystemService(ConnectivityManager::class.java)

    fun snapshot(): Pair<String, Boolean> {
        val network = manager.activeNetwork ?: return "Desconectado" to false
        val caps = manager.getNetworkCapabilities(network) ?: return "Indisponível" to false
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Dados móveis"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            else -> "Outra conexão"
        }
        return transport to true
    }

    fun isMetered(): Boolean = manager.isActiveNetworkMetered
}

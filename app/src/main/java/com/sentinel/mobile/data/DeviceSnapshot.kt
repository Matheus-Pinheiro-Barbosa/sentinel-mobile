package com.sentinel.mobile.data

data class DeviceSnapshot(
    val networkTransport: String,
    val isConnected: Boolean,
    val isMetered: Boolean,
    val bluetoothState: String,
    val observedAt: Long = System.currentTimeMillis()
)

data class SentinelEvent(
    val id: Long = System.currentTimeMillis(),
    val title: String,
    val detail: String,
    val severity: Severity,
    val timestamp: Long = System.currentTimeMillis()
)

enum class Severity { INFO, ATTENTION, SUSPICIOUS }

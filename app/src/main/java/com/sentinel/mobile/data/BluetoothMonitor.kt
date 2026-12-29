package com.sentinel.mobile.data

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

class BluetoothMonitor(private val context: Context) {
    fun stateLabel(): String {
        val manager = context.getSystemService(BluetoothManager::class.java)
            ?: return "Não disponível"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT)
            != PackageManager.PERMISSION_GRANTED
        ) return "Permissão necessária"
        val adapter = manager.adapter ?: return "Não suportado"
        return if (adapter.isEnabled) "Ligado" else "Desligado"
    }
}

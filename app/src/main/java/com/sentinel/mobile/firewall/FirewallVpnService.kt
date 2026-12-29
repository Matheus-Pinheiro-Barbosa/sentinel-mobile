package com.sentinel.mobile.firewall

import android.content.Intent
import android.net.VpnService
import android.os.Binder
import android.os.IBinder

/**
 * VPN lifecycle shell for the firewall MVP.
 *
 * Deliberately does not establish a default route or silently black-hole traffic.
 * A packet forwarding/filtering engine must be implemented and tested before
 * this service is allowed to create a TUN interface.
 */
class FirewallVpnService : VpnService() {
    inner class LocalBinder : Binder() {
        fun service(): FirewallVpnService = this@FirewallVpnService
    }

    private val binder = LocalBinder()
    @Volatile private var running = false

    override fun onBind(intent: Intent?): IBinder {
        return if (intent?.action == SERVICE_INTERFACE) super.onBind(intent) else binder
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Safe placeholder: no traffic is routed or blocked in this build.
        running = false
        stopSelf(startId)
        return START_NOT_STICKY
    }

    fun isRunning(): Boolean = running
}

package com.plugin.vpnservice

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.result.ActivityResult
import app.tauri.annotation.Command
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import android.webkit.WebView
import org.json.JSONArray

@InvokeArg
class PingArgs {
    var value: String? = null
}

@InvokeArg
class ManagementSnapshotArgs {
    var snapshot: String = ""
}

@InvokeArg
class StartVpnArgs {
    var ipv4Addr: String? = null
    var ipv4Addrs: Array<String> = emptyArray()
    var routes: Array<String> = emptyArray()
    var dns: String? = null
    var dnsServers: Array<String> = emptyArray()
    var searchDomains: Array<String> = emptyArray()
    var disallowedApplications: Array<String> = emptyArray()
    var mtu: Int? = null
}

@TauriPlugin
class VpnServicePlugin(private val activity: Activity) : Plugin(activity) {
    @Command
    @androidx.annotation.RequiresApi(23)
    fun readManagementSnapshot(invoke: Invoke) {
        try {
            val result = JSObject()
            result.put("snapshot", ManagementStorage.read(activity) ?: org.json.JSONObject.NULL)
            invoke.resolve(result)
        } catch (_: Exception) {
            invoke.reject("Unable to read management storage; existing data was not replaced")
        }
    }

    @Command
    @androidx.annotation.RequiresApi(23)
    fun writeManagementSnapshot(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ManagementSnapshotArgs::class.java)
            ManagementStorage.write(activity, args.snapshot)
            invoke.resolve()
        } catch (_: Exception) {
            invoke.reject("Unable to save management storage")
        }
    }

    companion object {
        @Volatile
        private var tileActionCallback: (String) -> Boolean = { false }

        fun dispatchTileAction(action: String): Boolean = tileActionCallback(action)
    }

    private val implementation = Example()
    private val tileActionHandler: (String) -> Boolean = { action ->
        val data = JSObject()
        data.put("action", action)
        trigger("vpn_tile_action", data)
        true
    }

    override fun load(webView: WebView) {
        println("load vpn service plugin")
        TauriVpnService.triggerCallback = { event, data ->
            println("vpn: triggerCallback $event $data")
            trigger(event, data)
        }
        tileActionCallback = tileActionHandler
    }

    override fun onDestroy() {
        if (tileActionCallback === tileActionHandler) {
            tileActionCallback = { false }
        }
        super.onDestroy()
    }

    @Command
    fun ping(invoke: Invoke) {
        val args = invoke.parseArgs(PingArgs::class.java)

        val ret = JSObject()
        ret.put("value", implementation.pong(args.value ?: "default value :("))
        invoke.resolve(ret)
    }

    @Command
    fun prepareVpn(invoke: Invoke) {
        activity.runOnUiThread {
            println("prepare vpn in plugin")
            val it = VpnService.prepare(activity)
            if (it != null) {
                startActivityForResult(invoke, it, "onPrepareVpnResult")
                return@runOnUiThread
            }
            val ret = JSObject()
            ret.put("granted", true)
            invoke.resolve(ret)
        }
    }

    @ActivityCallback
    fun onPrepareVpnResult(invoke: Invoke, result: ActivityResult) {
        val ret = JSObject()
        ret.put("granted", result.resultCode == Activity.RESULT_OK)
        invoke.resolve(ret)
    }

    @Command
    fun startVpn(invoke: Invoke) {
        val args = invoke.parseArgs(StartVpnArgs::class.java)
        activity.runOnUiThread {
            println("start vpn in plugin, args: $args")

            TauriVpnService.self?.onRevoke()

            val it = VpnService.prepare(activity)
            val ret = JSObject()
            if (it != null) {
                ret.put("errorMsg", "need_prepare")
            } else {
                val intent = Intent(activity, TauriVpnService::class.java)
                intent.putExtra(TauriVpnService.IPV4_ADDR, args.ipv4Addr)
                intent.putExtra(TauriVpnService.IPV4_ADDRS, args.ipv4Addrs)
                intent.putExtra(TauriVpnService.ROUTES, args.routes)
                intent.putExtra(TauriVpnService.DNS, args.dns)
                intent.putExtra(TauriVpnService.DNS_SERVERS, args.dnsServers)
                intent.putExtra(TauriVpnService.SEARCH_DOMAINS, args.searchDomains)
                intent.putExtra(TauriVpnService.DISALLOWED_APPLICATIONS, args.disallowedApplications)
                intent.putExtra(TauriVpnService.MTU, args.mtu)

                if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
                    activity.startForegroundService(intent)
                } else {
                    activity.startService(intent)
                }
            }
            invoke.resolve(ret)
        }
    }

    @Command
    fun stopVpn(invoke: Invoke) {
        activity.runOnUiThread {
            println("stop vpn in plugin")
            TauriVpnService.self?.onRevoke()
            activity.stopService(Intent(activity, TauriVpnService::class.java))
            println("stop vpn in plugin end")
            invoke.resolve(JSObject())
        }
    }

    @Command
    fun getVpnStatus(invoke: Invoke) {
        val ret = JSObject()
        ret.put("running", TauriVpnService.self != null)
        ret.put("ipv4Addr", TauriVpnService.ipv4Addr)
        ret.put("ipv4Addrs", JSONArray(TauriVpnService.ipv4Addrs))
        ret.put("routes", JSONArray(TauriVpnService.routes))
        ret.put("dns", TauriVpnService.dns)
        ret.put("dnsServers", JSONArray(TauriVpnService.dnsServers))
        ret.put("searchDomains", JSONArray(TauriVpnService.searchDomains))
        invoke.resolve(ret)
    }

    @Command
    fun consumeVpnTileAction(invoke: Invoke) {
        val ret = JSObject()
        ret.put("action", EasyTierVpnTileService.consumePendingAction(activity))
        invoke.resolve(ret)
    }
}

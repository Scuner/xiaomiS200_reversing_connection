package run.miscale.receiver

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.util.Log
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/**
 * Listens over HTTP and accepts the weight from the ESP32 over Wi-Fi.
 * No Bluetooth on the phone is involved — that is the whole point.
 *
 * The bridge sends:  POST /weight  {"weight_kg": 90.8, "timestamp": 1788024356}
 * A 200 means "received and stored" — the bridge waits for exactly that
 * before it powers itself down.
 */
class ReceiverService : Service() {

    companion object {
        const val PORT = 8080
        private const val TAG = "MiScaleReceiver"
        private const val CHANNEL = "miscale"

        @Volatile var running = false
        @Volatile var lastWeight: Double = 0.0
        @Volatile var lastTime: Long = 0
        @Volatile var lastError: String? = null
        @Volatile var received: Int = 0

        /**
         * LAN address. WifiManager.connectionInfo no longer returns an IP on
         * Android 14+, so walk the network interfaces instead.
         */
        fun localIp(context: Context): String {
            try {
                for (iface in NetworkInterface.getNetworkInterfaces()) {
                    if (!iface.isUp || iface.isLoopback) continue
                    for (addr in iface.inetAddresses) {
                        if (addr is Inet4Address && !addr.isLoopbackAddress) {
                            return addr.hostAddress ?: continue
                        }
                    }
                }
            } catch (_: Exception) {
            }
            return "no network"
        }
    }

    private var server: ServerSocket? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        startForeground(1, notification("Waiting for weight on port $PORT"))
        thread(name = "miscale-http") { serve() }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        running = false
        try { server?.close() } catch (_: Exception) {}
        super.onDestroy()
    }

    private fun notification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "Weight receiver", NotificationManager.IMPORTANCE_LOW)
            )
        }
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Scale Bridge")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_upload)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java).notify(1, notification(text))
    }

    private fun serve() {
        try {
            server = ServerSocket(PORT)
            running = true
            lastError = null
            Log.i(TAG, "listening on port $PORT")
            while (running) {
                val client = server!!.accept()
                try {
                    handle(client)
                } catch (e: Exception) {
                    Log.w(TAG, "request failed: ${e.message}")
                } finally {
                    try { client.close() } catch (_: Exception) {}
                }
            }
        } catch (e: Exception) {
            running = false
            lastError = e.message
            Log.e(TAG, "server died: ${e.message}")
        }
    }

    private fun handle(socket: Socket) {
        val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
        val request = reader.readLine() ?: return

        var contentLength = 0
        while (true) {
            val line = reader.readLine() ?: break
            if (line.isEmpty()) break
            val lower = line.lowercase()
            if (lower.startsWith("content-length:")) {
                contentLength = lower.substringAfter(":").trim().toIntOrNull() ?: 0
            }
        }

        val out = socket.getOutputStream()

        if (!request.startsWith("POST")) {
            // GET — status plus what is actually stored in Health Connect.
            // Handy to check from outside without looking at the phone screen.
            val records = try {
                runBlocking { HealthWriter.recentWeights(this@ReceiverService) }
            } catch (e: Exception) {
                emptyList()
            }
            val list = records.take(10).joinToString(",") {
                """{"kg":${"%.2f".format(java.util.Locale.ROOT, it.first)},"time":"${it.second}"}"""
            }
            val body = """{"ok":true,"received":$received,"last_weight":$lastWeight,""" +
                    """"health_connect_records":${records.size},"recent":[$list]}"""
            out.write(httpResponse(200, body).toByteArray())
            out.flush()
            return
        }

        val buf = CharArray(contentLength)
        var read = 0
        while (read < contentLength) {
            val n = reader.read(buf, read, contentLength - read)
            if (n < 0) break
            read += n
        }
        val body = String(buf, 0, read)
        Log.i(TAG, "received: $body")

        try {
            val json = JSONObject(body)
            val kg = json.getDouble("weight_kg")
            val ts = json.optLong("timestamp", 0)

            runBlocking { HealthWriter.writeWeight(this@ReceiverService, kg, ts) }

            lastWeight = kg
            lastTime = if (ts > 0) ts else System.currentTimeMillis() / 1000
            received++
            lastError = null
            updateNotification("Last weight: %.2f kg".format(java.util.Locale.ROOT, kg))

            // 200 goes out ONLY after a successful write — the bridge waits for it
            out.write(httpResponse(200, """{"ok":true}""").toByteArray())
        } catch (e: Exception) {
            lastError = e.message
            Log.e(TAG, "write failed: ${e.message}")
            out.write(httpResponse(500, """{"ok":false,"error":"${e.message}"}""").toByteArray())
        }
        out.flush()
    }

    private fun httpResponse(code: Int, body: String): String {
        val status = if (code == 200) "200 OK" else "500 Internal Server Error"
        return "HTTP/1.1 $status\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: ${body.toByteArray().size}\r\n" +
                "Connection: close\r\n\r\n$body"
    }
}

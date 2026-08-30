package run.miscale.receiver

import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.health.connect.client.HealthConnectClient
import androidx.health.connect.client.PermissionController
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var status: TextView
    private val ui = Handler(Looper.getMainLooper())

    private val askPermissions =
        registerForActivityResult(PermissionController.createRequestPermissionResultContract()) {
            refresh()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        status = findViewById(R.id.status)

        findViewById<Button>(R.id.btnPermissions).setOnClickListener {
            if (HealthWriter.available(this)) {
                askPermissions.launch(HealthWriter.PERMISSIONS)
            } else {
                status.text = "Health Connect is unavailable. Install it from the Play Store."
            }
        }

        findViewById<Button>(R.id.btnStart).setOnClickListener {
            startForegroundService(Intent(this, ReceiverService::class.java))
            ui.postDelayed({ refresh() }, 500)
        }

        findViewById<Button>(R.id.btnStop).setOnClickListener {
            stopService(Intent(this, ReceiverService::class.java))
            ui.postDelayed({ refresh() }, 500)
        }

        // Start the receiver on our own; no reason to make the user press a button.
        if (!ReceiverService.running) {
            startForegroundService(Intent(this, ReceiverService::class.java))
        }

        tick()
    }

    private fun tick() {
        refresh()
        ui.postDelayed({ tick() }, 1000)
    }

    private fun refresh() {
        lifecycleScope.launch {
            val sb = StringBuilder()

            val hc = when (HealthConnectClient.getSdkStatus(this@MainActivity)) {
                HealthConnectClient.SDK_AVAILABLE -> "available"
                HealthConnectClient.SDK_UNAVAILABLE_PROVIDER_UPDATE_REQUIRED -> "update required"
                else -> "unavailable"
            }
            sb.append("Health Connect: $hc\n")

            val granted = try {
                HealthWriter.hasPermissions(this@MainActivity)
            } catch (e: Exception) {
                false
            }
            sb.append("Write permission: ${if (granted) "granted" else "MISSING"}\n\n")

            sb.append("Receiver: ${if (ReceiverService.running) "running" else "stopped"}\n")
            sb.append("Address: http://${ReceiverService.localIp(this@MainActivity)}:${ReceiverService.PORT}/weight\n")
            sb.append("Measurements received: ${ReceiverService.received}\n")

            if (ReceiverService.lastWeight > 0) {
                val t = SimpleDateFormat("dd.MM.yyyy HH:mm:ss", Locale.getDefault())
                    .format(Date(ReceiverService.lastTime * 1000))
                sb.append("\nLast weight: %.2f kg\n%s\n".format(Locale.ROOT, ReceiverService.lastWeight, t))
            }
            ReceiverService.lastError?.let { sb.append("\nError: $it\n") }

            // read back from Health Connect — that is the source of truth
            try {
                val recs = HealthWriter.recentWeights(this@MainActivity)
                sb.append("\nIn Health Connect (2 days): ${recs.size} records\n")
                val fmt = SimpleDateFormat("dd.MM HH:mm:ss", Locale.getDefault())
                recs.take(5).forEach { (kg, t) ->
                    sb.append("   %.2f kg  %s\n".format(Locale.ROOT, kg, fmt.format(Date(t.toEpochMilli()))))
                }
            } catch (e: Exception) {
                sb.append("\nHealth Connect read: ${e.message}\n")
            }

            sb.append("\nPut this address into POST_URL in the firmware config.h.")
            status.text = sb.toString()
        }
    }
}

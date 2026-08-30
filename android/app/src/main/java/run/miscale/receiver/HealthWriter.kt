package run.miscale.receiver

import android.content.Context
import androidx.health.connect.client.HealthConnectClient
import androidx.health.connect.client.permission.HealthPermission
import androidx.health.connect.client.records.WeightRecord
import androidx.health.connect.client.records.metadata.Device
import androidx.health.connect.client.records.metadata.Metadata
import androidx.health.connect.client.units.Mass
import java.time.Instant
import java.time.ZoneId

/**
 * Writes weight into Health Connect. From there Samsung Health, Google Health
 * and anything else you have authorised can pick it up.
 */
object HealthWriter {

    val PERMISSIONS = setOf(
        HealthPermission.getWritePermission(WeightRecord::class),
        HealthPermission.getReadPermission(WeightRecord::class),
    )

    fun available(context: Context): Boolean =
        HealthConnectClient.getSdkStatus(context) == HealthConnectClient.SDK_AVAILABLE

    fun client(context: Context): HealthConnectClient =
        HealthConnectClient.getOrCreate(context)

    suspend fun hasPermissions(context: Context): Boolean {
        if (!available(context)) return false
        val granted = client(context).permissionController.getGrantedPermissions()
        return granted.containsAll(PERMISSIONS)
    }

    /**
     * Read back what is actually stored in Health Connect for the last two days.
     * Lets you tell "the write failed" apart from "it was written but the
     * consuming app does not read it".
     */
    suspend fun recentWeights(context: Context): List<Pair<Double, Instant>> {
        if (!available(context)) return emptyList()
        val end = Instant.now().plusSeconds(3600)
        val start = end.minus(2, java.time.temporal.ChronoUnit.DAYS)
        val resp = client(context).readRecords(
            androidx.health.connect.client.request.ReadRecordsRequest(
                WeightRecord::class,
                androidx.health.connect.client.time.TimeRangeFilter.between(start, end)
            )
        )
        return resp.records.map { it.weight.inKilograms to it.time }.sortedByDescending { it.second }
    }

    /**
     * @param kg weight in kilograms
     * @param epochSeconds moment of the weigh-in; 0 means "now"
     */
    suspend fun writeWeight(context: Context, kg: Double, epochSeconds: Long) {
        val time = if (epochSeconds > 0) Instant.ofEpochSecond(epochSeconds) else Instant.now()
        val offset = ZoneId.systemDefault().rules.getOffset(time)

        // Be explicit about provenance: an automatic reading from a scale.
        // Samsung Health tends to ignore foreign records with empty metadata.
        val record = WeightRecord(
            metadata = Metadata(
                device = Device(
                    manufacturer = "Xiaomi",
                    model = "Smart Scale S200",
                    type = Device.TYPE_SCALE,
                ),
                recordingMethod = Metadata.RECORDING_METHOD_AUTOMATICALLY_RECORDED,
            ),
            weight = Mass.kilograms(kg),
            time = time,
            zoneOffset = offset,
        )
        client(context).insertRecords(listOf(record))
    }
}

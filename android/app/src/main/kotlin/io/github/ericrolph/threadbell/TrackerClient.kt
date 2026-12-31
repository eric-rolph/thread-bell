package io.github.ericrolph.threadbell

import android.content.Context
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

object TrackerClient {
    private const val PREFS = "thread_bell_prefs"

    fun hostUrl(ctx: Context): String =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("host", "http://192.168.1.50:17840")!!

    fun token(ctx: Context): String =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("token", "")!!

    fun savePairing(ctx: Context, host: String, tok: String) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("host", host.trim())
            .putString("token", tok.trim())
            .apply()
    }

    suspend fun syncOnce(ctx: Context): JSONObject? = withContext(Dispatchers.IO) {
        val base = hostUrl(ctx).trimEnd('/')
        val tok = token(ctx)
        val conn = (URL("$base/api/v1/snapshot").openConnection() as HttpURLConnection).apply {
            connectTimeout = 6000
            readTimeout = 8000
            if (tok.isNotEmpty()) setRequestProperty("Authorization", "Bearer $tok")
        }
        val body = runCatching {
            if (conn.responseCode == 200) conn.inputStream.bufferedReader().readText() else null
        }.getOrNull() ?: return@withContext null

        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val prevState = prefs.getString("rust_state", null)
        val settings = JSONObject(body).optJSONObject("settings") ?: JSONObject()
        val out = Core.evaluateSnapshot(prevState, settings, body, System.currentTimeMillis() / 1000)
            ?: return@withContext null
        prefs.edit().putString("rust_state", out.getString("state")).apply()

        out.optJSONObject("notification")?.let { note ->
            val tag = note.optString("tag", "thread-bell")
            val channel = if (tag.contains("stuck")) ThreadBellApp.CH_STUCK else ThreadBellApp.CH_UPDATES
            val builder = NotificationCompat.Builder(ctx, channel)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(note.optString("title"))
                .setContentText(note.optString("body"))
                .setStyle(NotificationCompat.BigTextStyle().bigText("${note.optString("body")}\n${note.optString("footer")}"))
                .setAutoCancel(true)
            runCatching { NotificationManagerCompat.from(ctx).notify(tag.hashCode(), builder.build()) }
        }
        out
    }
}

class TrackerSyncWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        return if (TrackerClient.syncOnce(applicationContext) != null) Result.success() else Result.retry()
    }
}

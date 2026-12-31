package io.github.ericrolph.threadbell

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

class ThreadBellApp : Application() {
    override fun onCreate() {
        super.onCreate()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CH_STUCK, "Stuck & urgent alerts", NotificationManager.IMPORTANCE_HIGH)
            )
            nm.createNotificationChannel(
                NotificationChannel(CH_UPDATES, "Turn updates", NotificationManager.IMPORTANCE_DEFAULT)
            )
        }
        val req = PeriodicWorkRequestBuilder<TrackerSyncWorker>(15, TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .build()
        WorkManager.getInstance(this)
            .enqueueUniquePeriodicWork("thread_bell_sync", ExistingPeriodicWorkPolicy.KEEP, req)
    }

    companion object {
        const val CH_STUCK = "thread_bell_stuck"
        const val CH_UPDATES = "thread_bell_updates"
    }
}

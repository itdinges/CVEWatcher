package app.cvemonitor

import android.app.Application
import androidx.room.Room
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import app.cvemonitor.data.AppDb
import app.cvemonitor.data.MIGRATION_1_2
import app.cvemonitor.data.Repository
import app.cvemonitor.data.SEED_CALLBACK
import app.cvemonitor.work.RefreshWorker
import java.util.concurrent.TimeUnit

class CveApp : Application() {
    lateinit var repository: Repository
        private set

    override fun onCreate() {
        super.onCreate()
        val db = Room.databaseBuilder(this, AppDb::class.java, "cve.db")
            .addMigrations(MIGRATION_1_2)
            .addCallback(SEED_CALLBACK)
            .build()
        repository = Repository(this, db)

        val request = PeriodicWorkRequestBuilder<RefreshWorker>(1, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .build()
        WorkManager.getInstance(this)
            .enqueueUniquePeriodicWork("refresh", ExistingPeriodicWorkPolicy.KEEP, request)
    }
}

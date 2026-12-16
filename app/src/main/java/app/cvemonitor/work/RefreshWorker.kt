package app.cvemonitor.work

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import app.cvemonitor.CveApp

class RefreshWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result =
        try {
            (applicationContext as CveApp).repository.refresh(notify = true)
            Result.success()
        } catch (e: Exception) {
            Result.retry()
        }
}

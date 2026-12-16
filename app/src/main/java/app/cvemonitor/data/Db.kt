package app.cvemonitor.data

import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "cve")
data class Cve(
    @PrimaryKey val id: String,
    val description: String,
    val cvss: Double?,
    val severity: String, // CRITICAL, HIGH or UNKNOWN (KEV-only)
    val published: Long,
    val kev: Boolean,
    val epss: Double?,
    val products: String, // vendor/product names used for watchlist matching
) {
    fun matches(terms: List<String>) =
        terms.any { description.contains(it, true) || products.contains(it, true) }
}

@Entity(tableName = "watch_term")
data class WatchTerm(@PrimaryKey val term: String)

@Dao
interface CveDao {
    @Query("SELECT * FROM cve ORDER BY kev DESC, published DESC")
    fun observeCves(): Flow<List<Cve>>

    @Query("SELECT * FROM cve WHERE id IN (:ids)")
    suspend fun getAll(ids: List<String>): List<Cve>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(items: List<Cve>)

    @Query("DELETE FROM cve WHERE published < :cutoff")
    suspend fun deleteOlderThan(cutoff: Long)

    @Query("SELECT * FROM watch_term ORDER BY term")
    fun observeTerms(): Flow<List<WatchTerm>>

    @Query("SELECT term FROM watch_term")
    suspend fun terms(): List<String>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun addTerm(term: WatchTerm)

    @Query("DELETE FROM watch_term WHERE term = :term")
    suspend fun removeTerm(term: String)
}

@Database(entities = [Cve::class, WatchTerm::class], version = 1, exportSchema = false)
abstract class AppDb : RoomDatabase() {
    abstract fun dao(): CveDao
}

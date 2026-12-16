package app.cvemonitor.data

import androidx.room.migration.Migration
import androidx.room.RoomDatabase
import androidx.sqlite.db.SupportSQLiteDatabase

val DEFAULT_FEEDS = listOf(
    Feed("https://advisories.ncsc.nl/rss/advisories", "NCSC-NL"),
    Feed("https://www.cisa.gov/cybersecurity-advisories/all.xml", "CISA"),
    Feed("https://api.msrc.microsoft.com/update-guide/rss", "Microsoft MSRC"),
)
const val DEFAULT_TERM = "Microsoft"

private fun SupportSQLiteDatabase.seed() {
    execSQL("INSERT OR IGNORE INTO watch_term (term) VALUES (?)", arrayOf(DEFAULT_TERM))
    DEFAULT_FEEDS.forEach { execSQL("INSERT OR IGNORE INTO feed (url, name) VALUES (?, ?)", arrayOf(it.url, it.name)) }
}

val MIGRATION_1_2 = object : Migration(1, 2) {
    override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS advisory (link TEXT NOT NULL, title TEXT NOT NULL, " +
                "summary TEXT NOT NULL, source TEXT NOT NULL, published INTEGER NOT NULL, PRIMARY KEY(link))",
        )
        db.execSQL("CREATE TABLE IF NOT EXISTS feed (url TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(url))")
        db.seed()
    }
}

val SEED_CALLBACK = object : RoomDatabase.Callback() {
    override fun onCreate(db: SupportSQLiteDatabase) = db.seed()
}

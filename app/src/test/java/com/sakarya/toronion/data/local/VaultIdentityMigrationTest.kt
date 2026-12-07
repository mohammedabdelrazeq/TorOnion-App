package com.sakarya.toronion.data.local

import androidx.sqlite.db.SupportSQLiteDatabase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy

class VaultIdentityMigrationTest {

    @Test
    fun normalizeDisplayName_trimsCollapsesAndFallsBackToAnonymous() {
        assertEquals(IdentityEntity.DEFAULT_DISPLAY_NAME, VaultRepository.normalizeDisplayName(""))
        assertEquals(IdentityEntity.DEFAULT_DISPLAY_NAME, VaultRepository.normalizeDisplayName("   \n\t  "))
        assertEquals("Alice", VaultRepository.normalizeDisplayName("  Alice  "))
        assertEquals("Peer A", VaultRepository.normalizeDisplayName("  Peer\n\t  A  "))

        val overlyLong = "A".repeat(60)
        assertEquals(
            VaultRepository.MAX_DISPLAY_NAME_LENGTH,
            VaultRepository.normalizeDisplayName(overlyLong).length
        )
    }

    @Test
    fun identityEntity_defaultsDisplayNameAndRedactsPrivateKey() {
        val identity = IdentityEntity(
            onionAddress = "4czshckoipeivtdvraljxvfywjtzu2c3uey3mvwlhawzj5d2ckfsraad.onion",
            onionPrivateKey = "ED25519-V3:SUPER_SECRET_KEY_MATERIAL"
        )
        assertEquals("Anonymous", identity.displayName)
        assertTrue(identity.toString().contains("displayName=Anonymous"))
        assertTrue(identity.toString().contains("onionPrivateKey=[REDACTED]"))
        assertFalse(identity.toString().contains("SUPER_SECRET_KEY_MATERIAL"))
    }

    @Test
    fun migration3To4_addsNonNullDisplayNameColumnWithAnonymousDefault() {
        assertEquals(3, AppDatabase.MIGRATION_3_4.startVersion)
        assertEquals(4, AppDatabase.MIGRATION_3_4.endVersion)

        val executedSql = mutableListOf<String>()
        val dbProxy = Proxy.newProxyInstance(
            SupportSQLiteDatabase::class.java.classLoader,
            arrayOf(SupportSQLiteDatabase::class.java)
        ) { _, method, args ->
            if (method.name == "execSQL" && args != null && args.isNotEmpty() && args[0] is String) {
                executedSql.add(args[0] as String)
            }
            null
        } as SupportSQLiteDatabase

        AppDatabase.MIGRATION_3_4.migrate(dbProxy)

        assertEquals(1, executedSql.size)
        val sql = executedSql.single()
        assertTrue(sql.contains("ALTER TABLE", ignoreCase = true))
        assertTrue(sql.contains("identities"))
        assertTrue(sql.contains("ADD COLUMN"))
        assertTrue(sql.contains("displayName"))
        assertTrue(sql.contains("TEXT NOT NULL DEFAULT 'Anonymous'"))
    }

    @Test
    fun sanitizeContactAlias_rejectsBlankAndTrimsOrCapsValidAlias() {
        org.junit.Assert.assertNull(VaultRepository.sanitizeContactAlias(""))
        org.junit.Assert.assertNull(VaultRepository.sanitizeContactAlias("   \n\t  "))
        assertEquals("Peer A", VaultRepository.sanitizeContactAlias("  Peer\t\n  A  "))

        val longAlias = "X".repeat(80)
        assertEquals(
            VaultRepository.MAX_CONTACT_ALIAS_LENGTH,
            VaultRepository.sanitizeContactAlias(longAlias)!!.length
        )
    }
}

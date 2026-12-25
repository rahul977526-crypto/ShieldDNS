package com.shielddns.app.engine

import android.content.Context
import com.shielddns.app.data.DefaultBlocklists
import com.shielddns.app.data.EngineStats
import com.shielddns.app.data.PreferencesRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.TimeUnit

class BlocklistManager(
    private val context: Context,
    private val engine: NativeDnsEngine,
    private val prefs: PreferencesRepository
) {
    private val listsDir = File(context.filesDir, "blocklists").apply { mkdirs() }
    private val starterFile = File(listsDir, "starter_builtin.txt")

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(45, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    suspend fun loadAllIntoEngine(): EngineStats = withContext(Dispatchers.IO) {
        ensureStarterAssetCopied()

        engine.reset()
        // Always load built-in curated starter list (offline immediate protection)
        if (starterFile.exists()) {
            engine.loadFile(starterFile.absolutePath)
        }

        // Load enabled remote blocklist caches
        val enabledIds = prefs.enabledLists.value
        for (source in DefaultBlocklists.ALL) {
            if (source.id in enabledIds) {
                val file = cacheFile(source.id)
                if (file.exists() && file.length() > 0) {
                    engine.loadFile(file.absolutePath)
                }
            }
        }

        // Apply user custom blocklist & allowlist (allowlist overrides blocklist in engine)
        for (domain in prefs.customBlocklist.value) {
            engine.addDomain(domain, isAllow = false)
        }
        for (domain in prefs.customAllowlist.value) {
            engine.addDomain(domain, isAllow = true)
        }

        engine.getStats()
    }

    suspend fun updateRemoteBlocklists(
        onProgress: (String) -> Unit = {}
    ): Result<EngineStats> = withContext(Dispatchers.IO) {
        runCatching {
            val enabledIds = prefs.enabledLists.value
            val targets = DefaultBlocklists.ALL.filter { it.id in enabledIds }
            var successCount = 0

            for (source in targets) {
                onProgress("Updating ${source.name}...")
                val req = Request.Builder()
                    .url(source.url)
                    .header("User-Agent", "ShieldDNS-Android/1.0")
                    .build()

                try {
                    httpClient.newCall(req).execute().use { resp ->
                        if (resp.isSuccessful) {
                            val body = resp.body ?: return@use
                            val tmp = File(listsDir, "${source.id}.tmp")
                            body.byteStream().use { input ->
                                tmp.outputStream().use { output ->
                                    input.copyTo(output, bufferSize = 32 * 1024)
                                }
                            }
                            if (tmp.length() > 64) {
                                tmp.renameTo(cacheFile(source.id))
                                successCount++
                            } else {
                                tmp.delete()
                            }
                        }
                    }
                } catch (_: Exception) {
                    // Keep previously cached list if one mirror fails
                }
            }

            if (successCount > 0 || targets.isEmpty()) {
                prefs.setLastListUpdateMs(System.currentTimeMillis())
            }
            onProgress("Reloading engine...")
            loadAllIntoEngine()
        }
    }

    fun applySingleCustomRule(domain: String, isAllow: Boolean) {
        if (isAllow) {
            prefs.addAllowDomain(domain)
            engine.addDomain(domain, isAllow = true)
        } else {
            prefs.addBlockDomain(domain)
            engine.addDomain(domain, isAllow = false)
        }
    }

    private fun cacheFile(id: String): File = File(listsDir, "$id.txt")

    private fun ensureStarterAssetCopied() {
        if (starterFile.exists() && starterFile.length() > 0) return
        context.assets.open("starter_blocklist.txt").use { input ->
            starterFile.outputStream().use { output ->
                input.copyTo(output)
            }
        }
    }
}

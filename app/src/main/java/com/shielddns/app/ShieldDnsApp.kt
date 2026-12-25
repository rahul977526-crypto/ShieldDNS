package com.shielddns.app

import android.app.Application
import com.shielddns.app.data.PreferencesRepository
import com.shielddns.app.data.StatsStore
import com.shielddns.app.engine.BlocklistManager
import com.shielddns.app.engine.NativeDnsEngine

class ShieldDnsApp : Application() {
    lateinit var prefs: PreferencesRepository
        private set
    lateinit var statsStore: StatsStore
        private set
    lateinit var engine: NativeDnsEngine
        private set
    lateinit var blocklistManager: BlocklistManager
        private set

    override fun onCreate() {
        super.onCreate()
        prefs = PreferencesRepository(this)
        statsStore = StatsStore(prefs.getBlockedToday())
        engine = NativeDnsEngine()
        blocklistManager = BlocklistManager(this, engine, prefs)
    }
}

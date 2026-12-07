package com.sakarya.toronion

import android.app.Application

/**
 * Custom [Application] holding the shared [AppContainer] for TorOnion.
 */
class TorOnionApplication : Application() {
    val appContainer: AppContainer by lazy { AppContainer(this) }
}

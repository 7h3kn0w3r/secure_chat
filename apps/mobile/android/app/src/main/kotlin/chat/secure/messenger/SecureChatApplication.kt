package chat.secure.messenger

import android.app.Application

/**
 * Application entry point for Secure Chat.
 * Uses direct transport mode (no embedded Tor background service).
 */
class SecureChatApplication : Application() {
    override fun onCreate() {
        super.onCreate()
    }
}

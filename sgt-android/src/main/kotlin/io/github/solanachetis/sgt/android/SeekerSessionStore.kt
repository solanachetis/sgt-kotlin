package io.github.solanachetis.sgt.android

import android.content.Context
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Storage contract for persisting the MWA `authToken` and cached Seeker session metadata.
 */
interface SeekerSessionStore {
    fun load(): SeekerSession?
    fun save(session: SeekerSession)
    fun clear()
}

class InMemorySeekerSessionStore(
    private var current: SeekerSession? = null
) : SeekerSessionStore {
    override fun load(): SeekerSession? = current
    override fun save(session: SeekerSession) {
        current = session
    }
    override fun clear() {
        current = null
    }
}

class SharedPreferencesSeekerSessionStore(
    context: Context,
    prefsName: String = DEFAULT_PREFS_NAME
) : SeekerSessionStore {

    private val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    override fun load(): SeekerSession? {
        val raw = prefs.getString(KEY_SESSION_JSON, null) ?: return null
        return runCatching { json.decodeFromString<SeekerSession>(raw) }.getOrNull()
    }

    override fun save(session: SeekerSession) {
        prefs.edit()
            .putString(KEY_SESSION_JSON, json.encodeToString(session))
            .apply()
    }

    override fun clear() {
        prefs.edit().remove(KEY_SESSION_JSON).apply()
    }

    companion object {
        const val DEFAULT_PREFS_NAME = "io.github.solanachetis.sgt.session_prefs"
        private const val KEY_SESSION_JSON = "seeker_session_v1"
    }
}

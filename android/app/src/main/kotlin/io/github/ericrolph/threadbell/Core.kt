package io.github.ericrolph.threadbell

import org.json.JSONObject

/** JNI wrapper around the shared `thread-bell-bridge` Rust core. */
object Core {
    init {
        System.loadLibrary("thread_bell_bridge")
    }

    fun evaluateSnapshot(state: String?, settingsJson: JSONObject, snapshotJson: String, nowSec: Long): JSONObject? {
        val input = JSONObject()
            .put("state", state ?: JSONObject.NULL)
            .put("settings", settingsJson)
            .put("snapshot", JSONObject(snapshotJson))
            .put("now", nowSec)
        val out = process(input.toString().encodeToByteArray()) ?: return null
        return runCatching { JSONObject(out.decodeToString()) }.getOrNull()
    }

    @JvmStatic
    private external fun process(input: ByteArray): ByteArray?
}

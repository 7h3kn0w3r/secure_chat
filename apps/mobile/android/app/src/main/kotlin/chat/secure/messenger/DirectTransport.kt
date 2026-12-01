package chat.secure.messenger

import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * DirectTransport — Standard HTTP/HTTPS relay transport client.
 *
 * Replaces Tor SOCKS5 proxy transport when running in normal/direct mode.
 * All networking stays strictly inside Kotlin behind the Pigeon bridge (ADR-001).
 */
class DirectTransport(
    @Volatile var serverUrl: String = DEFAULT_SERVER_URL
) {
    companion object {
        const val DEFAULT_SERVER_URL = "http://192.168.1.7:8080"
    }

    data class HttpResponse(val statusCode: Int, val body: String)

    fun updateServerUrl(newUrl: String) {
        val trimmed = newUrl.trim().trimEnd('/')
        require(trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
            "Server URL must start with http:// or https://"
        }
        serverUrl = trimmed
    }

    fun checkHealth(timeoutMs: Int = 4000): Boolean = try {
        val resp = request("/health", method = "GET", body = null, timeoutMs = timeoutMs)
        resp.statusCode in 200..299
    } catch (_: Exception) {
        false
    }

    fun request(
        path: String,
        method: String = "GET",
        body: ByteArray? = null,
        timeoutMs: Int = 10_000
    ): HttpResponse {
        val base = serverUrl.trimEnd('/')
        val fullPath = if (path.startsWith("/")) path else "/$path"
        val conn = (URL("$base$fullPath").openConnection() as HttpURLConnection)
        try {
            conn.requestMethod = method
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "SecureChat/1.0")
            conn.setRequestProperty("Accept", "application/json")
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                conn.setFixedLengthStreamingMode(body.size)
                val out: OutputStream = conn.outputStream
                out.write(body)
                out.flush()
            }
            val code = conn.responseCode
            val stream: InputStream? = if (code >= 400) conn.errorStream else conn.inputStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            return HttpResponse(code, text)
        } finally {
            conn.disconnect()
        }
    }
}

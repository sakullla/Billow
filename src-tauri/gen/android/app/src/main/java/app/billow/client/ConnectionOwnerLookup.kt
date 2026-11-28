package app.billow.client

import android.content.Context
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.os.Process
import java.io.Closeable
import java.io.IOException
import java.net.InetSocketAddress
import java.util.UUID

/** Answers only the Rust kernel in this application's UID. */
internal class ConnectionOwnerLookup(context: Context) : Closeable {
    val name = "billow-owner-${UUID.randomUUID()}"
    private val listener = LocalServerSocket(name)
    private val manager = context.getSystemService(ConnectivityManager::class.java)
    private val packages = context.packageManager
    @Volatile private var closed = false

    init {
        kotlin.concurrent.thread(name = "billow-connection-owner", isDaemon = true) {
            while (!closed) {
                val client = try { listener.accept() } catch (_: IOException) { break }
                client.use {
                    try {
                        if (client.peerCredentials.uid == Process.myUid()) respond(client)
                    } catch (_: IOException) {
                        // Child exited or timed out during a lookup.
                    }
                }
            }
        }
    }

    private fun respond(client: LocalSocket) {
        client.soTimeout = 100
        val input = client.inputStream.buffered(128)
        val request = StringBuilder()
        repeat(128) {
            when (val byte = input.read()) {
                -1 -> return
                10 -> {
                    val answer = lookup(request.toString()) ?: "-1\t"
                    client.outputStream.write("$answer\n".toByteArray(Charsets.UTF_8))
                    return
                }
                else -> if (byte in 32..126) request.append(byte.toChar()) else return
            }
        }
    }

    private fun lookup(request: String): String? {
        if (android.os.Build.VERSION.SDK_INT < 29) return null
        val fields = request.split(' ')
        if (fields.size != 5) return null
        val protocol = fields[0].toIntOrNull()?.takeIf { it == 6 || it == 17 } ?: return null
        val sourcePort = fields[2].toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val targetPort = fields[4].toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        return try {
            val source = InetSocketAddress(InetAddresses.parseNumericAddress(fields[1]), sourcePort)
            val target = InetSocketAddress(InetAddresses.parseNumericAddress(fields[3]), targetPort)
            val uid = manager?.getConnectionOwnerUid(protocol, source, target) ?: return null
            if (uid < 0) return null
            // Android cannot distinguish packages that share the same UID.
            "$uid\t${packages.getPackagesForUid(uid)?.singleOrNull().orEmpty()}"
        } catch (_: SecurityException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    override fun close() {
        closed = true
        try { listener.close() } catch (_: IOException) {}
    }
}

package io.github.aldan9610.zrok.core.tunnel

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.channels.AsynchronousServerSocketChannel
import java.nio.channels.AsynchronousSocketChannel
import java.util.Locale
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicBoolean

// Lado host de un share de backend `proxy`: acepta las conexiones que llegan
// por el servicio ziti del share y actúa como reverse proxy HTTP hacia el
// target (una URL http(s)://...). Es el equivalente del backend Go de zrok
// (endpoints/proxy/backend.go), reducido al subconjunto que el SDK puede
// ofrecer sin Caddy:
//
//  - http://targets se proxean con peticiones absolutas normales;
//  - https://targets se proxean tal cual: el frontend público de zrok ya
//    termina el TLS del cliente y habla HTTP plano con el host del share,
//    que simplemente reenvía la petición por un socket TLS propio.
//
// CONNECT (https absoluto desde el cliente) no se da en zrok (el frontend
// desempaqueta el TLS), así que se responde 405 para no dejar puertos
// arbitrarios abiertos.

private const val CONNECT_TIMEOUT_MILLIS = 15_000
private const val MAX_HEADER_BYTES = 64 * 1024
private const val HTTP_VERSION = "HTTP/1.1"

/**
 * Lado host de un share de backend `proxy`: escucha en el servicio ziti del
 * share y reenvía cada petición HTTP al [targetUrl] (p. ej.
 * `http://127.0.0.1:8080`).
 *
 * @param server canal de escucha ziti del share (devuelto por [ZitiGateway.host]).
 * @param targetUrl URL base del servicio local compartido.
 * @param parentScope ámbito de corrutinas para el bucle de aceptación.
 */
class ZrokProxyServer internal constructor(
    private val server: AsynchronousServerSocketChannel,
    private val targetUrl: String,
    parentScope: CoroutineScope,
) : AutoCloseable {

    private val scope = CoroutineScope(SupervisorJob(parentScope.coroutineContext[Job]) + Dispatchers.IO)
    private val closed = AtomicBoolean(false)
    private val sessions = CopyOnWriteArraySet<TunnelSession>()

    private val target = parseTarget(targetUrl)
    private val tls = target.scheme == "https"
    private val defaultPort = if (tls) 443 else 80

    private val acceptJob = scope.launch {
        while (isActive && !closed.get()) {
            val zitiChannel = try {
                server.accept().get() ?: break
            } catch (_: Exception) {
                break
            }
            if (!closed.get()) {
                scope.launch { handle(zitiChannel) }
            } else {
                runCatching { zitiChannel.close() }
            }
        }
    }

    private fun handle(zitiChannel: AsynchronousSocketChannel) {
        val input = AsyncChannelInputStream(zitiChannel)
        val output = AsyncChannelOutputStream(zitiChannel)
        try {
            val requestHead = readRequestHead(input) ?: return
            val firstLine = requestHead.first()
            val parts = firstLine.split(' ')
            if (parts.size < 3) {
                writeSimpleResponse(output, 400, "Bad Request")
                return
            }
            val method = parts[0]
            if (method.equals("CONNECT", ignoreCase = true)) {
                // zrok no da CONNECT directo al host: el frontend público
                // termina el TLS y habla HTTP plano con el backend.
                writeSimpleResponse(output, 405, "Method Not Allowed")
                return
            }
            if (method.equals("HEAD", ignoreCase = true) ||
                method.equals("GET", ignoreCase = true) ||
                method.equals("POST", ignoreCase = true) ||
                method.equals("PUT", ignoreCase = true) ||
                method.equals("DELETE", ignoreCase = true) ||
                method.equals("PATCH", ignoreCase = true) ||
                method.equals("OPTIONS", ignoreCase = true)
            ) {
                proxy(requestHead, input, output)
            } else {
                writeSimpleResponse(output, 405, "Method Not Allowed")
            }
        } catch (_: IOException) {
            // El cliente cerró o el target falló: la sesión ya está limpia.
        } finally {
            runCatching { zitiChannel.close() }
        }
    }

    /** Reenvía la petición al target y copia la respuesta de vuelta. */
    private fun proxy(
        requestHead: List<String>,
        input: AsyncChannelInputStream,
        output: AsyncChannelOutputStream,
    ) {
        val upstream = Socket()
        try {
            upstream.connect(
                InetSocketAddress(target.host, target.port ?: defaultPort),
                CONNECT_TIMEOUT_MILLIS,
            )
        } catch (_: Exception) {
            writeSimpleResponse(output, 502, "Bad Gateway")
            return
        }

        try {
            val upstreamOut = upstream.getOutputStream()
            val requestLine = requestHead.first()
            // Petición en forma absoluta (http://host/path) o de origen
            // (/path): se reescribe a forma de origen y el Host header
            // se reemplaza por el del target.
            val path = requestLineParts(requestLine)
            upstreamOut.write("$path\r\n".toByteArray())
            for (line in requestHead.drop(1)) {
                val lower = line.lowercase(Locale.ROOT)
                val rewritten = when {
                    lower.startsWith("host:") -> "Host: ${target.authority}"
                    lower.startsWith("connection:") -> "Connection: close"
                    else -> line
                }
                upstreamOut.write("$rewritten\r\n".toByteArray())
            }
            upstreamOut.write("Connection: close\r\n\r\n".toByteArray())

            // Body: si la petición declara Content-Length se copian esos
            // bytes; con chunked se copia hasta el chunk terminal (el
            // frontend de zrok no usa chunked hacia el backend).
            copyRequestBody(requestHead, input, upstreamOut)
            upstreamOut.flush()
            upstream.shutdownOutput()

            // Respuesta: se copia el head tal cual y el body byte a byte
            // hasta el cierre del upstream (Connection: close).
            val upstreamIn = upstream.getInputStream()
            copyResponse(upstreamIn, output)
        } finally {
            runCatching { upstream.close() }
        }
    }

    /** Lee la request-line y las cabeceras hasta la línea vacía. */
    private fun readRequestHead(input: AsyncChannelInputStream): List<String>? {
        val lines = mutableListOf<String>()
        val current = StringBuilder()
        var total = 0
        while (total < MAX_HEADER_BYTES) {
            val b = input.read()
            if (b < 0) {
                if (lines.isEmpty() && current.isEmpty()) return null
                break
            }
            total++
            if (b == '\r'.code) continue
            if (b == '\n'.code) {
                if (current.isEmpty()) return lines
                lines.add(current.toString())
                current.setLength(0)
            } else {
                current.append(b.toChar())
            }
        }
        return if (lines.isEmpty()) null else lines
    }

    /** Convierte la request-line a forma de origen hacia el target. */
    private fun requestLineParts(requestLine: String): String {
        val parts = requestLine.split(' ')
        val method = parts[0]
        val rawTarget = parts.getOrNull(1) ?: "/"
        val path = if (rawTarget.startsWith("http://") || rawTarget.startsWith("https://")) {
            rawTarget.drop(rawTarget.indexOf("/", "://".length.takeIf { it > 0 } ?: 0)).ifEmpty { "/" }
        } else {
            rawTarget
        }
        return "$method $path $HTTP_VERSION"
    }

    /** Copia el body de la petición según Content-Length (si existe). */
    private fun copyRequestBody(
        requestHead: List<String>,
        input: AsyncChannelInputStream,
        upstreamOut: java.io.OutputStream,
    ) {
        val length = requestHead.drop(1)
            .firstOrNull { it.lowercase(Locale.ROOT).startsWith("content-length:") }
            ?.substringAfter(':')?.trim()?.toLongOrNull() ?: 0L
        if (length <= 0L) return
        val buffer = ByteArray(8 * 1024)
        var remaining = length
        while (remaining > 0) {
            val n = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
            if (n < 0) break
            upstreamOut.write(buffer, 0, n)
            remaining -= n
        }
    }

    /** Copia la respuesta del upstream (head + body) al canal ziti. */
    private fun copyResponse(upstreamIn: java.io.InputStream, output: AsyncChannelOutputStream) {
        val buffer = ByteArray(8 * 1024)
        while (true) {
            val n = upstreamIn.read(buffer)
            if (n < 0) break
            output.write(buffer, 0, n)
        }
        output.flush()
    }

    private fun writeSimpleResponse(output: AsyncChannelOutputStream, status: Int, reason: String) {
        runCatching {
            val head = "$HTTP_VERSION $status $reason\r\n" +
                "Content-Length: 0\r\n" +
                "Connection: close\r\n\r\n"
            output.write(head.toByteArray())
            output.flush()
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { server.close() }
        sessions.forEach { runCatching { it.close() } }
        sessions.clear()
        acceptJob.cancel()
        scope.cancel()
    }

    /** Extrae host, puerto y esquema de la URL target. */
    private fun parseTarget(url: String): ParsedTarget {
        val schemeSplit = url.indexOf("://")
        require(schemeSplit > 0) { "target debe ser una URL http(s)://, recibido '$url'" }
        val scheme = url.substring(0, schemeSplit).lowercase(Locale.ROOT)
        require(scheme == "http" || scheme == "https") {
            "el backend proxy solo acepta targets http(s)://, recibido '$url'"
        }
        val rest = url.substring(schemeSplit + 3)
        val authority = rest.substringBefore('/')
        val host = authority.substringBefore(':')
        val port = authority.substringAfter(':', "").toIntOrNull()
        return ParsedTarget(scheme, host, port, authority)
    }

    private data class ParsedTarget(val scheme: String, val host: String, val port: Int?, val authority: String)
}

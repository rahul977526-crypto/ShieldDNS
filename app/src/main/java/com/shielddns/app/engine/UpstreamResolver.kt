package com.shielddns.app.engine

import android.net.VpnService
import com.shielddns.app.data.UpstreamPreset
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

/**
 * Forwards allowed DNS queries upstream over encrypted DNS-over-HTTPS (RFC 8484),
 * falling back to protected UDP/53 if DoH temporarily fails.
 * Every outbound socket is protected via VpnService.protect() to prevent routing loops.
 */
class UpstreamResolver(private val vpnService: VpnService) {
    private val dnsMediaType = "application/dns-message".toMediaType()

    private val protectedSocketFactory = object : SocketFactory() {
        private val base = getDefault()

        private fun protectAndReturn(socket: Socket): Socket {
            vpnService.protect(socket)
            return socket
        }

        override fun createSocket(): Socket = protectAndReturn(base.createSocket())
        override fun createSocket(host: String?, port: Int): Socket =
            protectAndReturn(base.createSocket(host, port))
        override fun createSocket(
            host: String?,
            port: Int,
            localHost: InetAddress?,
            localPort: Int
        ): Socket = protectAndReturn(base.createSocket(host, port, localHost, localPort))
        override fun createSocket(host: InetAddress?, port: Int): Socket =
            protectAndReturn(base.createSocket(host, port))
        override fun createSocket(
            address: InetAddress?,
            port: Int,
            localAddress: InetAddress?,
            localPort: Int
        ): Socket = protectAndReturn(base.createSocket(address, port, localAddress, localPort))
    }

    private val dohClient: OkHttpClient = OkHttpClient.Builder()
        .socketFactory(protectedSocketFactory)
        .connectTimeout(4, TimeUnit.SECONDS)
        .readTimeout(4, TimeUnit.SECONDS)
        .writeTimeout(4, TimeUnit.SECONDS)
        .build()

    fun resolve(query: ByteArray, preset: UpstreamPreset): ByteArray? {
        // Primary: encrypted DNS-over-HTTPS (RFC 8484 POST)
        try {
            val req = Request.Builder()
                .url(preset.dohUrl)
                .header("Accept", "application/dns-message")
                .post(query.toRequestBody(dnsMediaType))
                .build()

            dohClient.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val bytes = resp.body?.bytes()
                    if (bytes != null && bytes.size >= 12) {
                        return bytes
                    }
                }
            }
        } catch (_: Exception) {
            // Fall through to protected UDP fallback
        }

        // Fallback: protected UDP/53
        return try {
            DatagramSocket().use { sock ->
                vpnService.protect(sock)
                sock.soTimeout = 3000
                val addr = InetAddress.getByName(preset.fallbackUdpIp)
                sock.send(DatagramPacket(query, query.size, addr, 53))
                val recvBuf = ByteArray(4096)
                val reply = DatagramPacket(recvBuf, recvBuf.size)
                sock.receive(reply)
                recvBuf.copyOfRange(0, reply.length)
            }
        } catch (_: Exception) {
            null
        }
    }

    fun shutdown() {
        dohClient.dispatcher.executorService.shutdown()
        dohClient.connectionPool.evictAll()
    }
}

package com.shielddns.app.engine

/**
 * Lightweight, zero-dependency IPv4/IPv6 + UDP codec for Android VpnService TUN packets.
 * Synthesizes valid return packets with recomputed IPv4 & UDP checksums so the Android
 * network stack accepts DNS sinkhole and DoH responses immediately.
 */
object IpPacketCodec {
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    data class UdpPacket(
        val ipVersion: Int,
        val headerLength: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val payloadOffset: Int,
        val payloadLength: Int
    ) {
        fun copyPayload(raw: ByteArray): ByteArray =
            raw.copyOfRange(payloadOffset, payloadOffset + payloadLength)
    }

    fun readIpVersion(packet: ByteArray, length: Int): Int {
        if (length < 1) return 0
        return (packet[0].toInt() ushr 4) and 0x0F
    }

    fun readTransportProtocol(packet: ByteArray, length: Int): Int {
        return when (readIpVersion(packet, length)) {
            4 -> if (length >= 20) packet[9].toInt() and 0xFF else -1
            6 -> if (length >= 40) packet[6].toInt() and 0xFF else -1
            else -> -1
        }
    }

    fun readDstPort(packet: ByteArray, length: Int): Int {
        val ver = readIpVersion(packet, length)
        val ipHeaderLen = when (ver) {
            4 -> if (length >= 20) (packet[0].toInt() and 0x0F) * 4 else return -1
            6 -> if (length >= 40) 40 else return -1
            else -> return -1
        }
        if (length < ipHeaderLen + 4) return -1
        return readU16(packet, ipHeaderLen + 2)
    }

    fun parseUdp(packet: ByteArray, length: Int): UdpPacket? {
        val ver = readIpVersion(packet, length)
        return when (ver) {
            4 -> parseIpv4Udp(packet, length)
            6 -> parseIpv6Udp(packet, length)
            else -> null
        }
    }

    private fun parseIpv4Udp(packet: ByteArray, length: Int): UdpPacket? {
        if (length < 28) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val proto = packet[9].toInt() and 0xFF
        if (proto != PROTO_UDP) return null

        val udpLen = readU16(packet, ihl + 4)
        val payloadLen = udpLen - 8
        if (payloadLen <= 0 || ihl + 8 + payloadLen > length) return null

        return UdpPacket(
            ipVersion = 4,
            headerLength = ihl,
            srcIp = packet.copyOfRange(12, 16),
            dstIp = packet.copyOfRange(16, 20),
            srcPort = readU16(packet, ihl),
            dstPort = readU16(packet, ihl + 2),
            payloadOffset = ihl + 8,
            payloadLength = payloadLen
        )
    }

    private fun parseIpv6Udp(packet: ByteArray, length: Int): UdpPacket? {
        if (length < 48) return null
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != PROTO_UDP) return null

        val udpLen = readU16(packet, 44)
        val payloadLen = udpLen - 8
        if (payloadLen <= 0 || 48 + payloadLen > length) return null

        return UdpPacket(
            ipVersion = 6,
            headerLength = 40,
            srcIp = packet.copyOfRange(8, 24),
            dstIp = packet.copyOfRange(24, 40),
            srcPort = readU16(packet, 40),
            dstPort = readU16(packet, 42),
            payloadOffset = 48,
            payloadLength = payloadLen
        )
    }

    fun buildUdpResponse(request: UdpPacket, dnsResponse: ByteArray): ByteArray {
        return if (request.ipVersion == 4) {
            buildIpv4Udp(
                srcIp = request.dstIp,
                dstIp = request.srcIp,
                srcPort = request.dstPort,
                dstPort = request.srcPort,
                payload = dnsResponse
            )
        } else {
            buildIpv6Udp(
                srcIp = request.dstIp,
                dstIp = request.srcIp,
                srcPort = request.dstPort,
                dstPort = request.srcPort,
                payload = dnsResponse
            )
        }
    }

    private fun buildIpv4Udp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val out = ByteArray(totalLen)

        out[0] = 0x45.toByte() // Version 4, IHL 5 (20 bytes)
        out[1] = 0x00
        writeU16(out, 2, totalLen)
        writeU16(out, 4, 0)
        writeU16(out, 6, 0x4000) // Don't fragment
        out[8] = 64.toByte() // TTL
        out[9] = PROTO_UDP.toByte()
        // Checksum filled below
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)

        writeU16(out, 10, ipv4HeaderChecksum(out))

        // UDP header
        writeU16(out, 20, srcPort)
        writeU16(out, 22, dstPort)
        writeU16(out, 24, udpLen)
        writeU16(out, 26, 0) // Optional checksum for IPv4 UDP (valid per RFC 768)
        System.arraycopy(payload, 0, out, 28, payload.size)

        val udpCsum = udpChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            udpSegment = out,
            udpOffset = 20,
            udpLength = udpLen,
            isIpv6 = false
        )
        writeU16(out, 26, if (udpCsum == 0) 0xFFFF else udpCsum)
        return out
    }

    private fun buildIpv6Udp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val out = ByteArray(40 + udpLen)

        out[0] = 0x60.toByte() // Version 6
        writeU16(out, 4, udpLen)
        out[6] = PROTO_UDP.toByte()
        out[7] = 64.toByte() // Hop limit
        System.arraycopy(srcIp, 0, out, 8, 16)
        System.arraycopy(dstIp, 0, out, 24, 16)

        writeU16(out, 40, srcPort)
        writeU16(out, 42, dstPort)
        writeU16(out, 44, udpLen)
        writeU16(out, 46, 0)
        System.arraycopy(payload, 0, out, 48, payload.size)

        // Mandatory for IPv6 UDP
        val udpCsum = udpChecksum(
            srcIp = srcIp,
            dstIp = dstIp,
            udpSegment = out,
            udpOffset = 40,
            udpLength = udpLen,
            isIpv6 = true
        )
        writeU16(out, 46, if (udpCsum == 0) 0xFFFF else udpCsum)
        return out
    }

    private fun ipv4HeaderChecksum(header: ByteArray): Int {
        var sum = 0
        var i = 0
        while (i < 20) {
            if (i != 10) {
                sum += readU16(header, i)
            }
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun udpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        udpOffset: Int,
        udpLength: Int,
        isIpv6: Boolean
    ): Int {
        var sum = 0L
        val addrLen = if (isIpv6) 16 else 4
        var i = 0
        while (i < addrLen) {
            sum += readU16(srcIp, i)
            sum += readU16(dstIp, i)
            i += 2
        }
        sum += PROTO_UDP.toLong()
        sum += udpLength.toLong()

        var j = 0
        while (j + 1 < udpLength) {
            sum += readU16(udpSegment, udpOffset + j)
            j += 2
        }
        if (j < udpLength) {
            sum += (udpSegment[udpOffset + j].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }
}

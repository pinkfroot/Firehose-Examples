import ssl
import socket
import gzip
import json

DLE = 0x10
STX = 0x02
ETX = 0x03


def de_stuff(packet):
    """Remove duplicate DLE bytes from the packet."""
    result = bytearray()
    i = 0
    while i < len(packet):
        if i < len(packet) - 1 and packet[i] == DLE and packet[i + 1] == DLE:
            result.append(DLE)
            i += 2
        else:
            result.append(packet[i])
            i += 1
    return bytes(result)


def pop_packet_from_buffer(buffer):
    """Attempt to extract a complete packet from the buffer.

    Returns (packet, remaining_buffer) or (None, buffer).
    """
    length = len(buffer)

    if length < 4:
        return None, buffer

    # Scan for end-of-packet (DLE+ETX not part of DLE+DLE stuffing)
    eop = -1
    i = 0
    while i < length - 1:
        if buffer[i] == DLE:
            if buffer[i + 1] == DLE:
                i += 2
            elif buffer[i + 1] == ETX:
                eop = i
                break
            else:
                i += 1
        else:
            i += 1

    if eop == -1:
        # No complete packet found
        if length >= 750000:
            print("Buffer is too large, clearing")
            return None, bytearray()
        return None, buffer

    # Extract packet (up to EOP, excluding DLE+ETX footer)
    packet = bytes(buffer[:eop])

    # Remove extracted packet and DLE+ETX from buffer
    remaining = buffer[eop + 2:]

    # Validate start delimiter
    if len(packet) < 2 or packet[0] != DLE or packet[1] != STX:
        print("Popped a packet without a valid start delimiter")
        return None, remaining

    # Strip DLE+STX header and de-stuff
    packet = de_stuff(packet[2:])

    return packet, remaining


def main():
    server = "hostname.planefinder.net"
    port = 80

    credentials = json.dumps({"username": "USER", "password": "PASS"})

    # Create TLS connection
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ssl_sock = context.wrap_socket(sock, server_hostname=server)

    try:
        ssl_sock.connect((server, port))
        print("Connected to", server)

        # Send authentication credentials
        ssl_sock.sendall((credentials + "\n").encode("utf-8"))

        buffer = bytearray()

        while True:
            data = ssl_sock.recv(4096)
            if not data:
                break

            buffer.extend(data)

            # Attempt to pop all complete packets from buffer
            while True:
                packet, buffer = pop_packet_from_buffer(buffer)
                if packet is None:
                    break

                try:
                    decompressed = gzip.decompress(packet)
                    planes = json.loads(decompressed)
                    print("Decoded", len(planes), "planes from payload")
                except Exception as e:
                    print("Failed to decode packet:", e)

    except Exception as e:
        print("Connection error:", e)
    finally:
        ssl_sock.close()


if __name__ == "__main__":
    main()

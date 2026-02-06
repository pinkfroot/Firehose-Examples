require 'socket'
require 'openssl'
require 'zlib'
require 'json'
require 'stringio'

DLE = 0x10
STX = 0x02
ETX = 0x03

def de_stuff(packet)
  result = []
  i = 0
  while i < packet.length
    if i < packet.length - 1 && packet[i] == DLE && packet[i + 1] == DLE
      result << DLE
      i += 2
    else
      result << packet[i]
      i += 1
    end
  end
  result.pack('C*')
end

def pop_packet_from_buffer(buffer)
  length = buffer.length

  return [nil, buffer] if length < 4

  # Scan for end-of-packet (DLE+ETX not part of DLE+DLE stuffing)
  eop = -1
  i = 0
  while i < length - 1
    if buffer[i] == DLE
      if buffer[i + 1] == DLE
        i += 2
      elsif buffer[i + 1] == ETX
        eop = i
        break
      else
        i += 1
      end
    else
      i += 1
    end
  end

  if eop == -1
    if length >= 750_000
      puts "Buffer is too large, clearing"
      return [nil, []]
    end
    return [nil, buffer]
  end

  # Extract packet (up to EOP, excluding DLE+ETX footer)
  packet = buffer[0...eop]

  # Remove extracted packet and DLE+ETX from buffer
  remaining = buffer[(eop + 2)..-1] || []

  # Validate start delimiter
  if packet.length < 2 || packet[0] != DLE || packet[1] != STX
    puts "Popped a packet without a valid start delimiter"
    return [nil, remaining]
  end

  # Strip DLE+STX header and de-stuff
  packet = de_stuff(packet[2..-1])

  [packet, remaining]
end

def main
  server = "hostname.planefinder.net"
  port = 80

  credentials = JSON.generate({ "username" => "USER", "password" => "PASS" })

  # Create TLS connection
  tcp_socket = TCPSocket.new(server, port)
  ssl_context = OpenSSL::SSL::SSLContext.new
  ssl_context.verify_mode = OpenSSL::SSL::VERIFY_NONE

  ssl_socket = OpenSSL::SSL::SSLSocket.new(tcp_socket, ssl_context)
  ssl_socket.connect
  puts "Connected to #{server}"

  # Send authentication credentials
  ssl_socket.write(credentials + "\n")

  buffer = []

  loop do
    data = ssl_socket.readpartial(4096)
    buffer.concat(data.bytes.to_a)

    # Buffer overflow protection
    if buffer.length >= 750_000
      puts "Buffer is too large, clearing"
      buffer.clear
      next
    end

    # Attempt to pop all complete packets from buffer
    loop do
      packet, buffer = pop_packet_from_buffer(buffer)
      break if packet.nil?

      begin
        gz = Zlib::GzipReader.new(StringIO.new(packet))
        decompressed = gz.read
        gz.close
        planes = JSON.parse(decompressed)
        puts "Decoded #{planes.length} planes from payload"
      rescue => e
        puts "Failed to decode packet: #{e.message}"
      end
    end
  end

rescue EOFError, OpenSSL::SSL::SSLError
  puts "Connection closed by server."
rescue => e
  puts "Connection error: #{e.message}"
ensure
  ssl_socket&.close
  tcp_socket&.close
end

main

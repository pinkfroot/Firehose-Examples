import javax.net.ssl.*;
import java.io.*;
import java.util.*;
import java.util.zip.GZIPInputStream;

public class firehoseTest {

    static final int DLE = 0x10;
    static final int STX = 0x02;
    static final int ETX = 0x03;

    public static void main(String[] args) {
        String server = "hostname.planefinder.net";
        int port = 80;
        String credentials = "{\"username\":\"USER\",\"password\":\"PASS\"}\n";

        try {
            // Create TLS connection (accepting all certificates for example purposes)
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, new TrustManager[]{new X509TrustManager() {
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
                public void checkClientTrusted(java.security.cert.X509Certificate[] certs, String authType) {}
                public void checkServerTrusted(java.security.cert.X509Certificate[] certs, String authType) {}
            }}, new java.security.SecureRandom());

            SSLSocketFactory factory = sslContext.getSocketFactory();
            SSLSocket socket = (SSLSocket) factory.createSocket(server, port);
            socket.startHandshake();

            System.out.println("Connected to " + server);

            // Send authentication credentials
            OutputStream out = socket.getOutputStream();
            out.write(credentials.getBytes("UTF-8"));
            out.flush();

            InputStream in = socket.getInputStream();
            List<Byte> buffer = new ArrayList<>();

            int byteRead;
            while ((byteRead = in.read()) != -1) {
                buffer.add((byte) byteRead);

                // Buffer overflow protection
                if (buffer.size() >= 750000) {
                    System.out.println("Buffer is too large, clearing");
                    buffer.clear();
                    continue;
                }

                // Attempt to pop a valid packet from the buffer
                byte[] packet = popPacketFromBuffer(buffer);
                if (packet != null) {
                    try {
                        byte[] decompressed = decompress(packet);
                        String json = new String(decompressed, "UTF-8");
                        System.out.println("[" + new java.util.Date() + "]: Successfully decoded JSON packet (length: " + json.length() + ")");
                    } catch (Exception e) {
                        System.out.println("Failed to decode packet: " + e.getMessage());
                    }
                    buffer.clear();
                }
            }

            socket.close();
            System.out.println("Connection closed.");

        } catch (Exception e) {
            System.out.println("Connection error: " + e.getMessage());
        }
    }

    static byte[] popPacketFromBuffer(List<Byte> buffer) {
        int length = buffer.size();

        if (length < 4) return null;

        // Check if buffer ends with DLE+ETX
        if (buffer.get(length - 2) == DLE && buffer.get(length - 1) == ETX) {

            // Count consecutive DLE bytes going backwards
            int dleCount = 0;
            for (int i = length - 2; i >= 0; i--) {
                if (buffer.get(i) == DLE) {
                    dleCount++;
                } else {
                    break;
                }
            }

            // Even count means byte-stuffed, not end of packet
            if (dleCount % 2 == 0) return null;

            // Ensure packet begins with valid start delimiter
            if (buffer.get(0) != DLE || buffer.get(1) != STX) {
                System.out.println("Popped a packet without a valid start delimiter");
                return null;
            }

            // Extract payload (strip DLE+STX header and DLE+ETX footer)
            byte[] packet = new byte[length - 4];
            for (int i = 2; i < length - 2; i++) {
                packet[i - 2] = buffer.get(i);
            }

            return deStuff(packet);
        }

        return null;
    }

    static byte[] deStuff(byte[] packet) {
        ByteArrayOutputStream result = new ByteArrayOutputStream();

        for (int i = 0; i < packet.length; i++) {
            if (i < packet.length - 1 && packet[i] == DLE && packet[i + 1] == DLE) {
                result.write(DLE);
                i++;
            } else {
                result.write(packet[i]);
            }
        }

        return result.toByteArray();
    }

    static byte[] decompress(byte[] data) throws IOException {
        ByteArrayInputStream bais = new ByteArrayInputStream(data);
        GZIPInputStream gzip = new GZIPInputStream(bais);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();

        byte[] buf = new byte[4096];
        int len;
        while ((len = gzip.read(buf)) != -1) {
            baos.write(buf, 0, len);
        }

        gzip.close();
        return baos.toByteArray();
    }
}

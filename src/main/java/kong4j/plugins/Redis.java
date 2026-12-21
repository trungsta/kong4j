package kong4j.plugins;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;

import javax.net.ssl.SSLSocketFactory;

/** A minimal pooled RESP client, just enough for shared rate-limit counters. */
final class Redis {
    private final String host, username, password;
    private final int port, db, timeoutMs;
    private final boolean tls;
    private final ArrayBlockingQueue<Conn> idle = new ArrayBlockingQueue<>(64);

    private record Conn(Socket socket, InputStream in) {}

    Redis(String host, int port, String username, String password, int db, int timeoutMs, boolean tls) {
        this.host = host;
        this.port = port;
        this.username = username;
        this.password = password;
        this.db = db;
        this.timeoutMs = Math.max(timeoutMs, 1);
        this.tls = tls;
    }

    private Conn dial() throws IOException {
        Socket s = new Socket();
        s.connect(new InetSocketAddress(host, port), timeoutMs);
        if (tls) s = ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(s, host, port, true);
        s.setSoTimeout(timeoutMs);
        s.setTcpNoDelay(true);
        Conn c = new Conn(s, new BufferedInputStream(s.getInputStream()));
        List<List<String>> cmds = new ArrayList<>();
        if (!password.isEmpty()) cmds.add(username.isEmpty() ? List.of("AUTH", password) : List.of("AUTH", username, password));
        if (db != 0) cmds.add(List.of("SELECT", Integer.toString(db)));
        if (!cmds.isEmpty()) {
            try {
                pipeline(c, cmds);
            } catch (IOException e) {
                s.close();
                throw e;
            }
        }
        return c;
    }

    /** Runs the commands as one pipeline and returns one reply per command. */
    List<Object> run(List<List<String>> cmds) throws IOException {
        Conn c = idle.poll();
        boolean fresh = c == null;
        for (int attempt = 0; ; attempt++) {
            if (c == null) {
                c = dial();
                fresh = true;
            }
            try {
                List<Object> out = pipeline(c, cmds);
                if (!idle.offer(c)) c.socket.close();
                return out;
            } catch (IOException e) {
                try { c.socket.close(); } catch (IOException ignored) { /* already broken */ }
                c = null;
                // A pooled connection may have gone stale; retry once on a new one.
                if (fresh || attempt > 0 || e instanceof ReplyError) throw e;
            }
        }
    }

    static final class ReplyError extends IOException {
        ReplyError(String m) { super(m); }
    }

    private static List<Object> pipeline(Conn c, List<List<String>> cmds) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        for (List<String> cmd : cmds) {
            buf.writeBytes(("*" + cmd.size() + "\r\n").getBytes(StandardCharsets.US_ASCII));
            for (String a : cmd) {
                byte[] b = a.getBytes(StandardCharsets.UTF_8);
                buf.writeBytes(("$" + b.length + "\r\n").getBytes(StandardCharsets.US_ASCII));
                buf.writeBytes(b);
                buf.writeBytes("\r\n".getBytes(StandardCharsets.US_ASCII));
            }
        }
        c.socket.getOutputStream().write(buf.toByteArray());
        c.socket.getOutputStream().flush();
        List<Object> out = new ArrayList<>();
        ReplyError first = null;
        for (int i = 0; i < cmds.size(); i++) {
            try {
                out.add(read(c.in));
            } catch (ReplyError e) {
                if (first == null) first = e;
                out.add(null);
            }
        }
        if (first != null) throw first;
        return out;
    }

    private static String line(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        while (true) {
            int ch = in.read();
            if (ch < 0) throw new IOException("redis: connection closed");
            if (ch == '\r') {
                in.read();
                return b.toString(StandardCharsets.UTF_8);
            }
            b.write(ch);
        }
    }

    private static Object read(InputStream in) throws IOException {
        String l = line(in);
        if (l.isEmpty()) throw new IOException("redis: short reply");
        String body = l.substring(1);
        switch (l.charAt(0)) {
            case '+': return body;
            case '-': throw new ReplyError("redis: " + body);
            case ':': return Long.parseLong(body);
            case '$': {
                int n = Integer.parseInt(body);
                if (n < 0) return null;
                byte[] b = in.readNBytes(n + 2);
                if (b.length < n + 2) throw new IOException("redis: short reply");
                return new String(b, 0, n, StandardCharsets.UTF_8);
            }
            case '*': {
                int n = Integer.parseInt(body);
                List<Object> arr = new ArrayList<>();
                for (int i = 0; i < n; i++) arr.add(read(in));
                return arr;
            }
            default: throw new IOException("redis: unexpected reply");
        }
    }
}

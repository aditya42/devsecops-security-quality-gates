package lab;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import org.apache.commons.lang3.StringUtils;

/** Fixed content only. No user accounts, URL input or file uploads. */
public final class Sample {
    private static final String PAGE = """
        <!doctype html><html lang="en"><meta charset="utf-8"><title>Release sample</title>
        <main><h1>Build verification</h1><p>Local test service</p>
        <a href="/health">Health check</a></main></html>
        """;

    private Sample() {}

    public static void main(String[] args) throws IOException {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 18086), 12);
        server.createContext("/", Sample::respond);
        server.start();
    }

    private static void respond(HttpExchange x) throws IOException {
        try (x) {
            String path = x.getRequestURI().getPath();
            boolean health = "/health".equals(path);
            var h = x.getResponseHeaders();
            h.set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
            h.set("X-Content-Type-Options", "nosniff");
            h.set("X-Frame-Options", "DENY");
            h.set("Referrer-Policy", "no-referrer");
            h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
            h.set("Cache-Control", "no-store");
            h.set("Content-Type", health ? "text/plain; charset=utf-8" : "text/html; charset=utf-8");
            int code = !x.getRequestMethod().equals("GET") ? 405 : health || "/".equals(path) ? 200 : 404;
            String content = health ? StringUtils.upperCase("ok", java.util.Locale.ROOT) : PAGE;
            byte[] bytes = (code == 200 ? content : "Unavailable").getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(code, bytes.length);
            x.getResponseBody().write(bytes);
        }
    }
}

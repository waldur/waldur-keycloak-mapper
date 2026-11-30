package org.waldur.keycloak.mapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import org.jboss.logging.Logger;

/**
 * Thin wrapper around the JDK HttpClient that all Waldur mappers share.
 * Centralises connect/request timeouts, the optional trust-all SSL
 * context for non-validated TLS, and the Token-auth header.
 */
final class WaldurHttpClient {

    private static final Logger LOGGER = Logger.getLogger(WaldurHttpClient.class.getName());

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);

    /** JDK HttpClients are thread-safe and pool connections, so one per TLS mode and connect timeout is shared. */
    private static final Map<String, HttpClient> SHARED = new ConcurrentHashMap<>();

    private final HttpClient client;
    private final String token;
    private final Duration requestTimeout;

    WaldurHttpClient(String token, boolean tlsValidationEnabled) {
        this(token, tlsValidationEnabled, CONNECT_TIMEOUT, REQUEST_TIMEOUT);
    }

    /** Overload for mappers on a latency-sensitive path that need shorter timeouts than the defaults. */
    WaldurHttpClient(String token, boolean tlsValidationEnabled, Duration connectTimeout, Duration requestTimeout) {
        this.client = build(tlsValidationEnabled, connectTimeout);
        this.token = token;
        this.requestTimeout = requestTimeout;
    }

    /** Wrap a shared client (see {@link #sharedClient}); the wrapper itself is cheap to create per call. */
    WaldurHttpClient(HttpClient client, String token, Duration requestTimeout) {
        this.client = client;
        this.token = token;
        this.requestTimeout = requestTimeout;
    }

    /** The process-wide client for this TLS mode and connect timeout, built on first use. */
    static HttpClient sharedClient(boolean tlsValidationEnabled, Duration connectTimeout) {
        return SHARED.computeIfAbsent(tlsValidationEnabled + ":" + connectTimeout.toMillis(),
                key -> build(tlsValidationEnabled, connectTimeout));
    }

    /** Convenience overload for callers that don't need to flip TLS validation. */
    WaldurHttpClient(String token) {
        this(token, true);
    }

    /**
     * GET the URL and return the response body as a String, or an empty string when the call fails
     * or the server returns a non-200 status. All exceptions are caught and logged so a flaky
     * Waldur API never throws into the mapper.
     */
    String get(String url) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(new URI(url))
                    .timeout(requestTimeout)
                    .GET()
                    .setHeader("Authorization", "Token " + token)
                    .build();
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            int statusCode = response.statusCode();
            LOGGER.infof("Waldur GET %s -> %d", url, statusCode);
            if (statusCode != 200) {
                return "";
            }
            return response.body();
        } catch (Exception e) {
            LOGGER.error(e.getMessage(), e);
            return "";
        }
    }

    /** Status code and body of a completed request. */
    record Response(int statusCode, String body) {}

    /**
     * GET the URL and return status and body whatever the status. Unlike {@link #get(String)}, transport
     * failures (timeouts, refused connections, TLS errors) are thrown, so a caller can tell an unreachable
     * Waldur from an empty answer. Nothing is logged here: the URL may carry personal data, so an invalid
     * URL is reported with a fixed message instead of the JDK's, which quotes it.
     */
    Response fetch(String url) throws IOException, InterruptedException {
        HttpRequest request;
        try {
            request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(requestTimeout)
                    .GET()
                    .setHeader("Authorization", "Token " + token)
                    .setHeader("Accept", "application/json")
                    .build();
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("invalid Waldur request URL");
        }
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        return new Response(response.statusCode(), response.body());
    }

    private static HttpClient build(boolean tlsValidationEnabled, Duration connectTimeout) {
        HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(connectTimeout);
        if (tlsValidationEnabled) {
            return builder.build();
        }
        try {
            TrustManager[] trustAll = new TrustManager[] {
                new X509TrustManager() {
                    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                    public void checkClientTrusted(X509Certificate[] certs, String authType) {}
                    public void checkServerTrusted(X509Certificate[] certs, String authType) {}
                }
            };
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, trustAll, new SecureRandom());
            return builder.sslContext(sslContext).build();
        } catch (Exception e) {
            LOGGER.warn("Failed to create permissive SSL context, falling back to default validation");
            return builder.build();
        }
    }
}

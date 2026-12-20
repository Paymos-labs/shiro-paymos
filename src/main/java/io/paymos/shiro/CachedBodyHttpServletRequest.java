package io.paymos.shiro;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/**
 * Bounded, replayable {@link HttpServletRequestWrapper} that streams and caches the exact raw
 * Paymos webhook payload up to {@code maxBodyBytes} ({@code <= 1 MiB}) BEFORE buffering unbounded
 * input, allowing downstream Jakarta Servlet, JAX-RS, or Spring controllers to re-read
 * {@link #getInputStream()} and {@link #getReader()} after Apache Shiro verifies the signature.
 */
public final class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {

    private static final int STREAM_CHUNK_SIZE = 8192;

    private final byte[] rawBody;

    /** Signal thrown when {@code Content-Length} or streamed bytes exceed {@code maxBodyBytes}. */
    public static final class PayloadTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        /**
         * Creates a new payload-too-large signal.
         *
         * @param message safe diagnostic message
         */
        public PayloadTooLargeException(String message) {
            super(message);
        }
    }

    /** Signal thrown when actual streamed byte count disagrees with a declared {@code Content-Length}. */
    public static final class ContentLengthMismatchException extends IOException {
        private static final long serialVersionUID = 1L;

        /**
         * Creates a new content-length mismatch signal.
         *
         * @param message safe diagnostic message
         */
        public ContentLengthMismatchException(String message) {
            super(message);
        }
    }

    private CachedBodyHttpServletRequest(HttpServletRequest request, byte[] rawBody) {
        super(Objects.requireNonNull(request, "request"));
        this.rawBody = rawBody;
    }

    /**
     * Enforces {@code Content-Length} pre-checks and reads the request body incrementally up to
     * {@code maxBodyBytes} ({@code <= 1 MiB}), returning a replayable request wrapper.
     *
     * @param request incoming Jakarta {@link HttpServletRequest}
     * @param maxBodyBytes hard byte limit ({@code 1..1048576})
     * @param declaredContentLength validated {@code Content-Length} header value, or {@code null}
     * @return replayable {@link CachedBodyHttpServletRequest}
     * @throws PayloadTooLargeException if declared or streamed bytes exceed {@code maxBodyBytes}
     * @throws ContentLengthMismatchException if streamed length disagrees with {@code declaredContentLength}
     * @throws IOException if the underlying servlet input stream fails
     */
    public static CachedBodyHttpServletRequest readAndWrap(
            HttpServletRequest request,
            int maxBodyBytes,
            Long declaredContentLength
    ) throws IOException {
        Objects.requireNonNull(request, "request");
        if (maxBodyBytes < 1 || maxBodyBytes > PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "maxBodyBytes must be between 1 and " + PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES + ".");
        }
        if (declaredContentLength != null && declaredContentLength > (long) maxBodyBytes) {
            throw new PayloadTooLargeException(
                    "Declared Content-Length exceeds maximum allowed size (" + maxBodyBytes + " bytes).");
        }
        long containerContentLength = request.getContentLengthLong();
        if (containerContentLength > (long) maxBodyBytes) {
            throw new PayloadTooLargeException(
                    "Request content length exceeds maximum allowed size (" + maxBodyBytes + " bytes).");
        }
        byte[] bodyBytes = readStreamLimited(request.getInputStream(), maxBodyBytes, declaredContentLength);
        return new CachedBodyHttpServletRequest(request, bodyBytes);
    }

    static byte[] readStreamLimited(
            InputStream in,
            int maxBodyBytes,
            Long declaredContentLength
    ) throws IOException {
        if (declaredContentLength != null && declaredContentLength > (long) maxBodyBytes) {
            throw new PayloadTooLargeException(
                    "Declared Content-Length exceeds maximum allowed size (" + maxBodyBytes + " bytes).");
        }
        if (in == null) {
            if (declaredContentLength != null && declaredContentLength > 0L) {
                throw new ContentLengthMismatchException(
                        "Request input stream was null despite positive Content-Length.");
            }
            return new byte[0];
        }
        int initialCapacity = declaredContentLength != null
                ? (int) Math.min(declaredContentLength, 16_384L)
                : 1024;
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(Math.max(initialCapacity, 64));
        byte[] chunk = new byte[STREAM_CHUNK_SIZE];
        int total = 0;
        int read;
        while ((read = in.read(chunk)) != -1) {
            if (read == 0) {
                continue;
            }
            if (total > maxBodyBytes - read) {
                throw new PayloadTooLargeException(
                        "Webhook body stream exceeded maximum allowed size (" + maxBodyBytes + " bytes).");
            }
            buffer.write(chunk, 0, read);
            total += read;
        }
        if (declaredContentLength != null && (long) total != declaredContentLength) {
            throw new ContentLengthMismatchException(
                    "Streamed webhook body length did not match declared Content-Length.");
        }
        return buffer.toByteArray();
    }

    /**
     * Returns a defensive copy of the cached raw webhook body bytes.
     *
     * @return raw body bytes copy
     */
    public byte[] rawBody() {
        return Arrays.copyOf(rawBody, rawBody.length);
    }

    byte[] rawBodyUnsafe() {
        return rawBody;
    }

    @Override
    public int getContentLength() {
        return rawBody.length;
    }

    @Override
    public long getContentLengthLong() {
        return rawBody.length;
    }

    @Override
    public ServletInputStream getInputStream() {
        return new ReplayableServletInputStream(rawBody);
    }

    @Override
    public BufferedReader getReader() {
        return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
    }

    private static final class ReplayableServletInputStream extends ServletInputStream {
        private final ByteArrayInputStream delegate;

        ReplayableServletInputStream(byte[] bytes) {
            this.delegate = new ByteArrayInputStream(bytes);
        }

        @Override
        public int read() {
            return delegate.read();
        }

        @Override
        public int read(byte[] b, int off, int len) {
            return delegate.read(b, off, len);
        }

        @Override
        public int available() {
            return delegate.available();
        }

        @Override
        public boolean isFinished() {
            return delegate.available() == 0;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setReadListener(ReadListener readListener) {
            throw new UnsupportedOperationException("Async ReadListener is not supported on cached webhook body.");
        }
    }

    @Override
    public String toString() {
        return "CachedBodyHttpServletRequest[bodyBytes=" + rawBody.length + "]";
    }
}

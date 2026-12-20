package io.paymos.shiro;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authz.UnauthenticatedException;
import org.apache.shiro.mgt.SecurityManager;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.subject.support.DefaultSubjectContext;
import org.apache.shiro.subject.support.SubjectThreadState;
import org.apache.shiro.web.filter.authc.AuthenticatingFilter;
import org.apache.shiro.web.mgt.WebSecurityManager;
import org.apache.shiro.web.servlet.ShiroHttpServletRequest;
import org.apache.shiro.web.subject.WebSubject;

/**
 * Stateless Apache Shiro 2.x {@link AuthenticatingFilter} for Paymos webhook endpoints
 * (compatible with {@code shiro.ini} filter chains, Spring Boot 3+, and Jakarta EE).
 *
 * <p>Configure in {@code shiro.ini}:
 * <pre>{@code
 * [main]
 * paymosRealm = io.paymos.shiro.PaymosWebhookRealm
 * paymosRealm.webhookSecret = ${env:PAYMOS_WEBHOOK_SECRET}
 * securityManager.realms = $paymosRealm
 *
 * paymosWebhook = io.paymos.shiro.PaymosWebhookAuthenticatingFilter
 *
 * [urls]
 * /webhooks/paymos = noSessionCreation, paymosWebhook
 * }</pre>
 *
 * <p>Security guarantees:
 * <ul>
 *   <li>Isolated ephemeral per-request Shiro {@link Subject}: never logs into a session-attached
 *       {@link WebSubject} and never reads, writes, creates, or invalidates any existing
 *       {@code JSESSIONID} {@link HttpSession}. Binds the ephemeral webhook {@link Subject} to
 *       {@code ThreadContext} strictly for {@link #executeChain} via {@link SubjectThreadState}
 *       and unconditionally restores prior thread state in {@code finally}.</li>
 *   <li>Fails closed even when mounted directly outside Shiro's {@code [urls]} chain resolver
 *       (overriding {@code PathMatchingFilter.preHandle}).</li>
 *   <li>Strict HTTP {@code POST} enforcement (rejecting {@code X-HTTP-Method-Override},
 *       {@code X-Method-Override}, and {@code X-HTTP-Method}) returning {@code 405 Method Not Allowed}
 *       with {@code Allow: POST}.</li>
 *   <li>Pre-body header framing validation rejecting forbidden signature aliases, duplicate
 *       {@code X-Webhook-Signature} headers, conflicting {@code Content-Length}/{@code Transfer-Encoding},
 *       duplicate or non-{@code chunked} {@code Transfer-Encoding}, non-identity {@code Content-Encoding},
 *       and (by default) non-{@code application/json} or non-UTF-8 {@code Content-Type}.</li>
 *   <li>Bounded streaming {@link CachedBodyHttpServletRequest} ({@code <= maxBodyBytes}, default
 *       {@code 1 MiB}) returning {@code 413 Payload Too Large} BEFORE buffering unbounded bodies,
 *       and passed to downstream controllers via {@link #executeChain} so {@code getInputStream()}
 *       and {@code getReader()} remain replayable.</li>
 *   <li>Attaches verified {@link PaymosWebhookPrincipal} to request attribute
 *       {@link #REQUEST_ATTRIBUTE_PRINCIPAL} and rolls back replay-store leases automatically if
 *       a downstream controller throws before commit or returns HTTP {@code 5xx} (preserving the
 *       replay lease if a {@code 2xx}/{@code 4xx} response was already committed).</li>
 *   <li>All rejections emit scrubbed RFC 9457 {@code application/problem+json; charset=utf-8}
 *       with {@code X-Content-Type-Options: nosniff}, {@code Cache-Control: no-store}, and zero
 *       stack traces or secret echoes.</li>
 * </ul>
 */
public class PaymosWebhookAuthenticatingFilter extends AuthenticatingFilter {

    /** Request attribute storing the verified {@link PaymosWebhookPrincipal} on login success. */
    public static final String REQUEST_ATTRIBUTE_PRINCIPAL = "io.paymos.shiro.WEBHOOK_PRINCIPAL";

    /** Request attribute storing a defensive copy of the verified raw webhook body bytes. */
    public static final String REQUEST_ATTRIBUTE_RAW_BODY = "io.paymos.shiro.WEBHOOK_RAW_BODY";

    private static final String ATTR_CACHED_REQUEST = "io.paymos.shiro.internal.CACHED_REQUEST";
    private static final String ATTR_SIGNATURE_HEADER = "io.paymos.shiro.internal.SIGNATURE_HEADER";
    private static final String ATTR_AUTH_TOKEN = "io.paymos.shiro.internal.AUTH_TOKEN";
    private static final String ATTR_EPHEMERAL_SUBJECT = "io.paymos.shiro.internal.EPHEMERAL_SUBJECT";

    private static final Map<String, String> ALLOW_POST_HEADER = Map.of("Allow", "POST");

    private static final PaymosProblemDetails PROBLEM_METHOD_NOT_ALLOWED = PaymosProblemDetails.localError(
            405, "method_not_allowed", "Method Not Allowed",
            "Webhook endpoint requires HTTP POST.");
    private static final PaymosProblemDetails PROBLEM_PAYLOAD_TOO_LARGE = PaymosProblemDetails.localError(
            413, "payload_too_large", "Payload Too Large",
            "Webhook payload exceeds maximum allowed size.");
    private static final PaymosProblemDetails PROBLEM_UNSUPPORTED_MEDIA_TYPE = PaymosProblemDetails.localError(
            415, "unsupported_media_type", "Unsupported Media Type",
            "Webhook endpoint requires uncompressed UTF-8 application/json content.");
    private static final PaymosProblemDetails PROBLEM_FORBIDDEN_ALIAS = PaymosProblemDetails.localError(
            400, "forbidden_header_alias", "Bad Request",
            "Non-canonical webhook signature header alias rejected; send X-Webhook-Signature only.");
    private static final PaymosProblemDetails PROBLEM_DUPLICATE_SIGNATURE = PaymosProblemDetails.localError(
            400, "duplicate_signature_header", "Bad Request",
            "Duplicate X-Webhook-Signature headers are not permitted.");
    private static final PaymosProblemDetails PROBLEM_INVALID_HEADER = PaymosProblemDetails.localError(
            400, "invalid_header", "Bad Request",
            "Webhook HTTP header syntax or framing is invalid.");
    private static final PaymosProblemDetails PROBLEM_INVALID_BODY = PaymosProblemDetails.localError(
            400, "invalid_payload", "Bad Request",
            "Webhook request body could not be read completely.");
    private static final PaymosProblemDetails PROBLEM_UNAUTHORIZED = PaymosProblemDetails.localError(
            401, "invalid_signature", "Unauthorized",
            "Webhook signature verification failed.");

    private volatile int maxBodyBytes = PaymosCatalog.DEFAULT_WEBHOOK_MAX_BODY_BYTES;
    private volatile boolean strictJsonContentType = true;
    private volatile String expectedEnvironment;
    private volatile boolean logoutAfterRequest;

    /**
     * Creates a {@link PaymosWebhookAuthenticatingFilter} with default hardened settings
     * ({@code maxBodyBytes = 1 MiB}, {@code strictJsonContentType = true}).
     */
    public PaymosWebhookAuthenticatingFilter() {
    }

    /**
     * Configures the maximum webhook payload size in bytes ({@code 1..1048576}, default {@code 1 MiB}).
     *
     * @param maxBodyBytes hard streaming body size limit in bytes
     */
    public void setMaxBodyBytes(int maxBodyBytes) {
        if (maxBodyBytes < 1 || maxBodyBytes > PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException(
                    "maxBodyBytes must be between 1 and " + PaymosCatalog.MAX_WEBHOOK_PAYLOAD_BYTES + ".");
        }
        this.maxBodyBytes = maxBodyBytes;
    }

    /**
     * Returns the configured maximum webhook payload size in bytes.
     *
     * @return max body bytes
     */
    public int getMaxBodyBytes() {
        return maxBodyBytes;
    }

    /**
     * Controls whether incoming webhooks must declare {@code Content-Type: application/json}
     * (default {@code true}).
     *
     * @param strictJsonContentType {@code true} to reject non-JSON media types with HTTP 415
     */
    public void setStrictJsonContentType(boolean strictJsonContentType) {
        this.strictJsonContentType = strictJsonContentType;
    }

    /**
     * Returns whether strict {@code application/json} media-type enforcement is enabled.
     *
     * @return {@code true} if enabled
     */
    public boolean isStrictJsonContentType() {
        return strictJsonContentType;
    }

    /**
     * Optionally overrides the expected Paymos environment ({@code "live"}, {@code "sandbox"},
     * or {@code "any"}) on tokens produced by this filter.
     *
     * @param expectedEnvironment optional environment override, or {@code null} to inherit realm setting
     */
    public void setExpectedEnvironment(String expectedEnvironment) {
        if (expectedEnvironment == null || expectedEnvironment.isBlank()) {
            this.expectedEnvironment = null;
            return;
        }
        String normalized = expectedEnvironment.trim().toLowerCase(Locale.ROOT);
        if (!"live".equals(normalized) && !"sandbox".equals(normalized) && !"any".equals(normalized)) {
            throw new IllegalArgumentException(
                    "expectedEnvironment must be 'live', 'sandbox', 'any', or null.");
        }
        this.expectedEnvironment = normalized;
    }

    /**
     * Returns the optional filter-level expected environment override, or {@code null}.
     *
     * @return expected environment override or {@code null}
     */
    public String getExpectedEnvironment() {
        return expectedEnvironment;
    }

    /**
     * Controls whether the ephemeral webhook {@link Subject} is explicitly logged out after
     * downstream handling finishes (the ephemeral subject is always session-isolated and unbound
     * from {@code ThreadContext} regardless of this flag).
     *
     * @param logoutAfterRequest {@code true} to invoke {@code logout()} on the ephemeral subject
     */
    public void setLogoutAfterRequest(boolean logoutAfterRequest) {
        this.logoutAfterRequest = logoutAfterRequest;
    }

    /**
     * Returns whether explicit ephemeral Subject logout after request completion is enabled.
     *
     * @return {@code true} if enabled
     */
    public boolean isLogoutAfterRequest() {
        return logoutAfterRequest;
    }

    /**
     * Fails closed even when this filter is registered directly in a Jakarta Servlet container or
     * Spring {@code FilterRegistrationBean} without Shiro {@code [urls]} path entries (where
     * {@link org.apache.shiro.web.filter.PathMatchingFilter} otherwise defaults to pass-through).
     *
     * @param request incoming servlet request
     * @param response outgoing servlet response
     * @return {@code true} only if cryptographic webhook verification succeeded
     * @throws Exception if filter authentication fails unexpectedly
     */
    @Override
    protected boolean preHandle(ServletRequest request, ServletResponse response) throws Exception {
        if (this.appliedPaths == null || this.appliedPaths.isEmpty()) {
            return onPreHandle(request, response, null);
        }
        return super.preHandle(request, response);
    }

    /**
     * Always returns {@code false} so webhook signature authentication is never bypassed or cached
     * across requests.
     *
     * @param request incoming servlet request
     * @param response outgoing servlet response
     * @param mappedValue filter configuration value
     * @return always {@code false}
     */
    @Override
    protected boolean isAccessAllowed(ServletRequest request, ServletResponse response, Object mappedValue) {
        return false;
    }

    @Override
    protected boolean onAccessDenied(ServletRequest request, ServletResponse response) throws Exception {
        if (!(request instanceof HttpServletRequest httpReq) || !(response instanceof HttpServletResponse httpResp)) {
            return false;
        }

        // 1. Enforce strict HTTP POST only (rejecting X-HTTP-Method-Override / X-Method-Override / X-HTTP-Method).
        if (!"POST".equals(httpReq.getMethod()) || hasMethodOverrideHeader(httpReq)) {
            writeProblemResponse(httpResp, PROBLEM_METHOD_NOT_ALLOWED, ALLOW_POST_HEADER);
            return false;
        }

        // 2. Inspect HTTP headers BEFORE reading request body.
        int limit = this.maxBodyBytes;
        List<Map.Entry<String, String>> rawHeaders = extractRawHeaders(httpReq);
        PaymosWebhookVerifier.HttpHeaderInspection inspection =
                PaymosWebhookVerifier.inspectHttpHeaders(rawHeaders, limit, this.strictJsonContentType);
        if (!inspection.valid()) {
            writeProblemResponse(httpResp, mapHeaderFailure(inspection.failureReason()), Map.of());
            return false;
        }

        // 3. Stream & bound raw body bytes BEFORE buffering; reject oversized bodies with HTTP 413.
        CachedBodyHttpServletRequest cachedRequest;
        try {
            cachedRequest = CachedBodyHttpServletRequest.readAndWrap(
                    httpReq, limit, inspection.declaredContentLength());
        } catch (CachedBodyHttpServletRequest.PayloadTooLargeException ex) {
            writeProblemResponse(httpResp, PROBLEM_PAYLOAD_TOO_LARGE, Map.of());
            return false;
        } catch (CachedBodyHttpServletRequest.ContentLengthMismatchException ex) {
            writeProblemResponse(httpResp, PROBLEM_INVALID_BODY, Map.of());
            return false;
        } catch (IOException ex) {
            writeProblemResponse(httpResp, PROBLEM_INVALID_BODY, Map.of());
            return false;
        }

        request.setAttribute(ATTR_CACHED_REQUEST, cachedRequest);
        request.setAttribute(ATTR_SIGNATURE_HEADER, inspection.signatureHeader());

        // 4. Mark request non-session-creating and authenticate against an isolated ephemeral Subject.
        request.setAttribute(DefaultSubjectContext.SESSION_CREATION_ENABLED, Boolean.FALSE);

        return executeLogin(request, response);
    }

    /**
     * Authenticates the webhook token against an isolated, session-less ephemeral Shiro
     * {@link Subject} so an incoming {@code JSESSIONID} {@link HttpSession} is NEVER read, written,
     * contaminated with {@link PaymosWebhookPrincipal}, or invalidated.
     *
     * @param request incoming servlet request
     * @param response outgoing servlet response
     * @return {@code true} if authentication succeeded and execution should continue
     * @throws Exception if login processing fails unexpectedly
     */
    @Override
    protected boolean executeLogin(ServletRequest request, ServletResponse response) throws Exception {
        AuthenticationToken token = createToken(request, response);
        if (token == null) {
            return onLoginFailure(null, new AuthenticationException("Missing webhook authentication token."), request, response);
        }
        try {
            Subject ephemeralSubject = buildIsolatedEphemeralSubject(request, response);
            ephemeralSubject.login(token);
            request.setAttribute(ATTR_EPHEMERAL_SUBJECT, ephemeralSubject);
            return onLoginSuccess(token, ephemeralSubject, request, response);
        } catch (AuthenticationException e) {
            return onLoginFailure(token, e, request, response);
        }
    }

    @Override
    protected AuthenticationToken createToken(ServletRequest request, ServletResponse response) {
        Object cachedObj = request.getAttribute(ATTR_CACHED_REQUEST);
        byte[] rawBody = (cachedObj instanceof CachedBodyHttpServletRequest cached)
                ? cached.rawBodyUnsafe()
                : new byte[0];
        Object sigObj = request.getAttribute(ATTR_SIGNATURE_HEADER);
        String signatureHeader = (sigObj instanceof String s) ? s : null;
        String host = getHost(request);
        PaymosWebhookAuthenticationToken token = new PaymosWebhookAuthenticationToken(
                rawBody,
                signatureHeader,
                host,
                this.expectedEnvironment
        );
        request.setAttribute(ATTR_AUTH_TOKEN, token);
        return token;
    }

    @Override
    protected boolean onLoginSuccess(
            AuthenticationToken token,
            Subject subject,
            ServletRequest request,
            ServletResponse response
    ) {
        PaymosWebhookPrincipal principal = subject != null && subject.getPrincipals() != null
                ? subject.getPrincipals().oneByType(PaymosWebhookPrincipal.class)
                : null;
        if (principal == null) {
            rollbackReplayLease(request);
            if (response instanceof HttpServletResponse httpResp) {
                writeProblemResponseQuietly(httpResp, PROBLEM_UNAUTHORIZED, Map.of());
            }
            return false;
        }
        request.setAttribute(REQUEST_ATTRIBUTE_PRINCIPAL, principal);
        if (token instanceof PaymosWebhookAuthenticationToken authToken) {
            request.setAttribute(REQUEST_ATTRIBUTE_RAW_BODY, authToken.rawBody());
        }
        return true;
    }

    @Override
    protected boolean onLoginFailure(
            AuthenticationToken token,
            AuthenticationException e,
            ServletRequest request,
            ServletResponse response
    ) {
        rollbackReplayLease(request);
        if (response instanceof HttpServletResponse httpResp) {
            PaymosProblemDetails problem;
            if (e instanceof PaymosWebhookAuthenticationException pwae) {
                problem = pwae.problemDetails();
            } else if (token instanceof PaymosWebhookAuthenticationToken authToken
                    && authToken.failureProblem() != null) {
                problem = authToken.failureProblem();
            } else {
                problem = PROBLEM_UNAUTHORIZED;
            }
            writeProblemResponseQuietly(httpResp, problem, Map.of());
        }
        return false;
    }

    /**
     * Binds the isolated ephemeral webhook {@link Subject} to {@code ThreadContext} strictly for
     * the downstream {@link FilterChain} invocation (unconditionally restoring any prior
     * {@code ThreadContext} state in {@code finally}), passes the replayable
     * {@link CachedBodyHttpServletRequest}, and rolls back any acquired replay-store lease if
     * downstream fails before commit or emits HTTP {@code 5xx}.
     *
     * @param request original servlet request
     * @param response servlet response
     * @param chain filter chain
     * @throws Exception if downstream processing fails
     */
    @Override
    protected void executeChain(ServletRequest request, ServletResponse response, FilterChain chain) throws Exception {
        Object wrapped = request.getAttribute(ATTR_CACHED_REQUEST);
        ServletRequest downstreamRequest = (wrapped instanceof CachedBodyHttpServletRequest cached)
                ? cached
                : request;
        Object subjectObj = request.getAttribute(ATTR_EPHEMERAL_SUBJECT);
        Subject ephemeralSubject = (subjectObj instanceof Subject s) ? s : null;
        SubjectThreadState threadState = ephemeralSubject != null ? new SubjectThreadState(ephemeralSubject) : null;

        boolean completedNormally = false;
        if (threadState != null) {
            threadState.bind();
        }
        try {
            super.executeChain(downstreamRequest, response, chain);
            completedNormally = true;
        } finally {
            try {
                boolean serverError = (response instanceof HttpServletResponse httpResp) && httpResp.getStatus() >= 500;
                boolean committedSuccess = !serverError && response.isCommitted();
                if ((!completedNormally && !committedSuccess) || serverError) {
                    rollbackReplayLease(request);
                }
                if (this.logoutAfterRequest && ephemeralSubject != null) {
                    try {
                        ephemeralSubject.logout();
                    } catch (RuntimeException ignored) {
                        // Best-effort cleanup of session-less ephemeral subject.
                    }
                }
            } finally {
                if (threadState != null) {
                    threadState.restore();
                }
            }
        }
    }

    @Override
    protected void cleanup(ServletRequest request, ServletResponse response, Exception existing)
            throws ServletException, IOException {
        boolean unauthenticated = isUnauthenticatedException(existing);
        try {
            if (existing != null) {
                boolean serverError = (response instanceof HttpServletResponse httpResp) && httpResp.getStatus() >= 500;
                boolean committedSuccess = !serverError && response.isCommitted();
                if (!committedSuccess || serverError) {
                    rollbackReplayLease(request);
                }
            }
        } finally {
            request.removeAttribute(ATTR_CACHED_REQUEST);
            request.removeAttribute(ATTR_SIGNATURE_HEADER);
            request.removeAttribute(ATTR_AUTH_TOKEN);
            request.removeAttribute(ATTR_EPHEMERAL_SUBJECT);
        }

        if (unauthenticated) {
            // Do NOT let AuthenticatingFilter.cleanup() re-enter onAccessDenied() on the drained stream.
            if (response instanceof HttpServletResponse httpResp && !httpResp.isCommitted()) {
                writeProblemResponseQuietly(httpResp, PROBLEM_UNAUTHORIZED, Map.of());
                return;
            }
            if (existing instanceof ServletException se) {
                throw se;
            }
            if (existing instanceof IOException ioe) {
                throw ioe;
            }
            throw new ServletException("Unauthenticated webhook request.", existing);
        }
        super.cleanup(request, response, existing);
    }

    private static Subject buildIsolatedEphemeralSubject(ServletRequest request, ServletResponse response) {
        SecurityManager securityManager = SecurityUtils.getSecurityManager();
        if (securityManager instanceof WebSecurityManager
                && request instanceof HttpServletRequest httpReq
                && response instanceof HttpServletResponse httpResp) {
            SessionlessHttpServletRequest sessionlessReq = new SessionlessHttpServletRequest(httpReq);
            SessionlessHttpServletResponse sessionlessResp = new SessionlessHttpServletResponse(httpResp);
            WebSubject.Builder builder = new WebSubject.Builder(securityManager, sessionlessReq, sessionlessResp);
            builder.sessionCreationEnabled(false);
            return builder.buildWebSubject();
        }
        return new Subject.Builder(securityManager)
                .sessionCreationEnabled(false)
                .buildSubject();
    }

    /**
     * Request wrapper used strictly for building an ephemeral {@link WebSubject} so Shiro's web
     * session managers ({@code ServletContainerSessionManager} and native
     * {@code DefaultWebSessionManager}) and {@code DefaultWebSessionStorageEvaluator} never observe
     * cookies, {@code ;JSESSIONID=} URI parameters, {@code ?JSESSIONID=} query parameters, or
     * mutate Shiro session attributes on the outer {@link HttpServletRequest}.
     */
    private static final class SessionlessHttpServletRequest extends HttpServletRequestWrapper {
        private final Map<String, Object> isolatedAttrs = new HashMap<>();

        SessionlessHttpServletRequest(HttpServletRequest request) {
            super(request);
        }

        @Override
        public HttpSession getSession() {
            return null;
        }

        @Override
        public HttpSession getSession(boolean create) {
            return null;
        }

        @Override
        public String getRequestedSessionId() {
            return null;
        }

        @Override
        public boolean isRequestedSessionIdValid() {
            return false;
        }

        @Override
        public boolean isRequestedSessionIdFromCookie() {
            return false;
        }

        @Override
        public boolean isRequestedSessionIdFromURL() {
            return false;
        }

        @Override
        public Cookie[] getCookies() {
            return null;
        }

        @Override
        public String getHeader(String name) {
            if ("cookie".equalsIgnoreCase(name)) {
                return null;
            }
            return super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            if ("cookie".equalsIgnoreCase(name)) {
                return Collections.emptyEnumeration();
            }
            return super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            Enumeration<String> raw = super.getHeaderNames();
            if (raw == null) {
                return Collections.emptyEnumeration();
            }
            List<String> filtered = new ArrayList<>();
            while (raw.hasMoreElements()) {
                String name = raw.nextElement();
                if (name != null && !"cookie".equalsIgnoreCase(name)) {
                    filtered.add(name);
                }
            }
            return Collections.enumeration(filtered);
        }

        @Override
        public String getRequestURI() {
            return stripUriParamsAndQuery(super.getRequestURI());
        }

        @Override
        public StringBuffer getRequestURL() {
            StringBuffer raw = super.getRequestURL();
            if (raw == null || raw.length() == 0) {
                return new StringBuffer(getRequestURI());
            }
            String url = raw.toString();
            int schemeIdx = url.indexOf("://");
            int pathStart = schemeIdx >= 0 ? url.indexOf('/', schemeIdx + 3) : url.indexOf('/');
            if (pathStart < 0) {
                int q = url.indexOf('?');
                int semi = url.indexOf(';');
                int cut = (q >= 0 && semi >= 0) ? Math.min(q, semi) : (q >= 0 ? q : semi);
                return new StringBuffer(cut >= 0 ? url.substring(0, cut) : url);
            }
            return new StringBuffer(url.substring(0, pathStart))
                    .append(stripUriParamsAndQuery(url.substring(pathStart)));
        }

        @Override
        public String getQueryString() {
            return null;
        }

        @Override
        public String getParameter(String name) {
            return null;
        }

        @Override
        public String[] getParameterValues(String name) {
            return null;
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            return Collections.emptyMap();
        }

        @Override
        public Enumeration<String> getParameterNames() {
            return Collections.emptyEnumeration();
        }

        @Override
        public Object getAttribute(String name) {
            if (DefaultSubjectContext.SESSION_CREATION_ENABLED.equals(name)) {
                return Boolean.FALSE;
            }
            if (isIsolatedSessionAttribute(name)) {
                return isolatedAttrs.get(name);
            }
            return super.getAttribute(name);
        }

        @Override
        public void setAttribute(String name, Object o) {
            if (DefaultSubjectContext.SESSION_CREATION_ENABLED.equals(name)) {
                return;
            }
            if (isIsolatedSessionAttribute(name)) {
                isolatedAttrs.put(name, o);
                return;
            }
            super.setAttribute(name, o);
        }

        @Override
        public void removeAttribute(String name) {
            if (DefaultSubjectContext.SESSION_CREATION_ENABLED.equals(name)) {
                return;
            }
            if (isIsolatedSessionAttribute(name)) {
                isolatedAttrs.remove(name);
                return;
            }
            super.removeAttribute(name);
        }

        private static boolean isIsolatedSessionAttribute(String name) {
            if (name == null) {
                return false;
            }
            return ShiroHttpServletRequest.REFERENCED_SESSION_ID.equals(name)
                    || ShiroHttpServletRequest.REFERENCED_SESSION_ID_SOURCE.equals(name)
                    || ShiroHttpServletRequest.REFERENCED_SESSION_ID_IS_VALID.equals(name)
                    || ShiroHttpServletRequest.REFERENCED_SESSION_IS_NEW.equals(name)
                    || name.startsWith("org.apache.shiro.");
        }

        private static String stripUriParamsAndQuery(String uri) {
            if (uri == null || uri.isEmpty()) {
                return "/";
            }
            int q = uri.indexOf('?');
            String noQuery = q >= 0 ? uri.substring(0, q) : uri;
            if (noQuery.indexOf(';') < 0) {
                return noQuery.isEmpty() ? "/" : noQuery;
            }
            StringBuilder sb = new StringBuilder(noQuery.length());
            int i = 0;
            int len = noQuery.length();
            while (i < len) {
                char c = noQuery.charAt(i);
                if (c == ';') {
                    while (i < len && noQuery.charAt(i) != '/') {
                        i++;
                    }
                } else {
                    sb.append(c);
                    i++;
                }
            }
            return sb.length() == 0 ? "/" : sb.toString();
        }
    }

    /**
     * Response wrapper used strictly for building the ephemeral {@link WebSubject} so Shiro's
     * default {@code CookieRememberMeManager} never emits spurious {@code Set-Cookie: rememberMe=deleteMe}
     * headers onto the live webhook {@link HttpServletResponse}. Never passed downstream to
     * {@link #executeChain}.
     */
    private static final class SessionlessHttpServletResponse extends HttpServletResponseWrapper {
        SessionlessHttpServletResponse(HttpServletResponse response) {
            super(response);
        }

        @Override
        public void addCookie(Cookie cookie) {
            // Suppress RememberMe / JSESSIONID cookie emission on stateless webhook logins.
        }

        @Override
        public void addHeader(String name, String value) {
            if ("set-cookie".equalsIgnoreCase(name)) {
                return;
            }
            super.addHeader(name, value);
        }

        @Override
        public void setHeader(String name, String value) {
            if ("set-cookie".equalsIgnoreCase(name)) {
                return;
            }
            super.setHeader(name, value);
        }

        @Override
        public String encodeURL(String url) {
            return url;
        }

        @Override
        public String encodeRedirectURL(String url) {
            return url;
        }
    }

    private static boolean isUnauthenticatedException(Exception existing) {
        if (existing instanceof UnauthenticatedException) {
            return true;
        }
        return existing instanceof ServletException && existing.getCause() instanceof UnauthenticatedException;
    }

    private static void rollbackReplayLease(ServletRequest request) {
        Object tokenObj = request.getAttribute(ATTR_AUTH_TOKEN);
        if (tokenObj instanceof PaymosWebhookAuthenticationToken authToken) {
            PaymosWebhookAuthenticationToken.ReplayLease lease = authToken.replayLease();
            if (lease != null) {
                lease.rollbackOnce();
            }
        }
    }

    private static boolean hasMethodOverrideHeader(HttpServletRequest req) {
        Enumeration<String> names = req.getHeaderNames();
        if (names == null) {
            return false;
        }
        while (names.hasMoreElements()) {
            String name = names.nextElement();
            if (name == null) {
                continue;
            }
            if ("x-http-method-override".equalsIgnoreCase(name)
                    || "x-method-override".equalsIgnoreCase(name)
                    || "x-http-method".equalsIgnoreCase(name)) {
                return true;
            }
        }
        return false;
    }

    private static List<Map.Entry<String, String>> extractRawHeaders(HttpServletRequest req) {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        Enumeration<String> names = req.getHeaderNames();
        if (names == null) {
            return out;
        }
        while (names.hasMoreElements()) {
            String name = names.nextElement();
            if (name == null) {
                continue;
            }
            Enumeration<String> values = req.getHeaders(name);
            if (values == null) {
                continue;
            }
            while (values.hasMoreElements()) {
                out.add(new AbstractMap.SimpleImmutableEntry<>(name, values.nextElement()));
            }
        }
        return out;
    }

    private static PaymosProblemDetails mapHeaderFailure(PaymosWebhookVerifier.FailureReason reason) {
        if (reason == null) {
            return PROBLEM_UNAUTHORIZED;
        }
        return switch (reason) {
            case PAYLOAD_TOO_LARGE -> PROBLEM_PAYLOAD_TOO_LARGE;
            case UNSUPPORTED_CONTENT_ENCODING, UNSUPPORTED_MEDIA_TYPE -> PROBLEM_UNSUPPORTED_MEDIA_TYPE;
            case FORBIDDEN_HEADER_ALIAS -> PROBLEM_FORBIDDEN_ALIAS;
            case DUPLICATE_SIGNATURE_HEADER -> PROBLEM_DUPLICATE_SIGNATURE;
            case INVALID_CONTENT_LENGTH, INVALID_TRANSFER_ENCODING, MALFORMED_HEADER -> PROBLEM_INVALID_HEADER;
            default -> PROBLEM_UNAUTHORIZED;
        };
    }

    private static void writeProblemResponseQuietly(
            HttpServletResponse response,
            PaymosProblemDetails problem,
            Map<String, String> extraHeaders
    ) {
        try {
            writeProblemResponse(response, problem, extraHeaders);
        } catch (IOException ignored) {
            // Client already disconnected while sending rejection response.
        }
    }

    private static void writeProblemResponse(
            HttpServletResponse response,
            PaymosProblemDetails problem,
            Map<String, String> extraHeaders
    ) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        byte[] jsonBytes = problem.toJson().getBytes(StandardCharsets.UTF_8);
        response.setStatus(problem.status());
        response.setContentType(PaymosProblemDetails.PROBLEM_JSON_MEDIA_TYPE);
        for (Map.Entry<String, String> header : PaymosProblemDetails.responseHeaders().entrySet()) {
            response.setHeader(header.getKey(), header.getValue());
        }
        for (Map.Entry<String, String> extra : extraHeaders.entrySet()) {
            response.setHeader(extra.getKey(), extra.getValue());
        }
        response.setContentLength(jsonBytes.length);
        OutputStream out = response.getOutputStream();
        out.write(jsonBytes);
        out.flush();
    }
}

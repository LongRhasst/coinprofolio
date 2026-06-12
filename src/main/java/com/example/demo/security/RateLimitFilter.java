package com.example.demo.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

/**
 * Simple in-memory rate limiter for auth endpoints.
 * TODO(security): Replace with distributed rate limiter (e.g., Redis + Bucket4j) for production
 * to support horizontal scaling.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private static final Logger logger = Logger.getLogger(RateLimitFilter.class.getName());

    private static final int LOGIN_MAX_REQUESTS = 5;
    private static final int REGISTER_MAX_REQUESTS = 3;
    private static final long WINDOW_MS = 60_000; // 1 minute

    private final Map<String, RateLimitEntry> rateLimitMap = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain) throws ServletException, IOException {

        String path = request.getRequestURI();
        String method = request.getMethod();

        // Only rate-limit POST requests to auth endpoints
        if ("POST".equalsIgnoreCase(method) && path.startsWith("/api/auth/")) {
            int maxRequests;
            if (path.endsWith("/login")) {
                maxRequests = LOGIN_MAX_REQUESTS;
            } else if (path.endsWith("/register")) {
                maxRequests = REGISTER_MAX_REQUESTS;
            } else {
                filterChain.doFilter(request, response);
                return;
            }

            String clientIp = getClientIp(request);
            String key = clientIp + ":" + path;

            RateLimitEntry entry = rateLimitMap.compute(key, (k, existing) -> {
                long now = System.currentTimeMillis();
                if (existing == null || now - existing.windowStart > WINDOW_MS) {
                    return new RateLimitEntry(now, new AtomicInteger(1));
                }
                existing.count.incrementAndGet();
                return existing;
            });

            if (entry.count.get() > maxRequests) {
                logger.warning("Rate limit exceeded for IP: " + clientIp + " on path: " + path);
                response.setStatus(429);
                response.setContentType("application/json");
                response.getWriter().write(
                        "{\"success\":false,\"message\":\"Too many requests. Please try again later.\"}");
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isBlank()) {
            return xForwardedFor.split(",")[0].strip();
        }
        return request.getRemoteAddr();
    }

    private static class RateLimitEntry {
        final long windowStart;
        final AtomicInteger count;

        RateLimitEntry(long windowStart, AtomicInteger count) {
            this.windowStart = windowStart;
            this.count = count;
        }
    }
}

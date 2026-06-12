package com.example.demo.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.logging.Logger;

@Service
public class JwtService {

    private static final Logger logger = Logger.getLogger(JwtService.class.getName());

    private final SecretKey signingKey;

    @Value("${app.jwt.access-token-expiration-ms:900000}")
    private long accessTokenExpirationMs;

    @Value("${app.jwt.refresh-token-expiration-ms:604800000}")
    private long refreshTokenExpirationMs;

    public JwtService() {
        this.signingKey = resolveSigningKey();
    }

    /**
     * Resolves the JWT signing key using a multi-tiered approach:
     * 1. Environment variable JWT_SECRET_KEY
     * 2. Local file jwt_secret.txt
     * 3. Securely generated ephemeral key (with warning)
     */
    private SecretKey resolveSigningKey() {
        // Tier 1: Environment variable
        String envSecret = System.getenv("JWT_SECRET_KEY");
        if (envSecret != null && !envSecret.isBlank()) {
            logger.info("JWT secret loaded from environment variable");
            return Keys.hmacShaKeyFor(Decoders.BASE64.decode(envSecret));
        }

        // Tier 2: Local file
        Path secretFile = Path.of("jwt_secret.txt");
        if (Files.exists(secretFile)) {
            try {
                String fileSecret = Files.readString(secretFile).strip();
                if (!fileSecret.isBlank()) {
                    logger.info("JWT secret loaded from jwt_secret.txt");
                    return Keys.hmacShaKeyFor(Decoders.BASE64.decode(fileSecret));
                }
            } catch (IOException e) {
                logger.warning("Failed to read jwt_secret.txt: " + e.getClass().getName());
            }
        }

        // Tier 3: Generate ephemeral secret
        logger.warning("JWT_SECRET_KEY not configured. Generating ephemeral secret. "
                + "This instance is isolated — tokens will not be valid across restarts or multiple instances!");
        byte[] randomBytes = new byte[64];
        new SecureRandom().nextBytes(randomBytes);
        return Keys.hmacShaKeyFor(randomBytes);
    }

    public String generateAccessToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails, accessTokenExpirationMs);
    }

    public String generateRefreshToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails, refreshTokenExpirationMs);
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public boolean validateToken(String token, UserDetails userDetails) {
        try {
            final String username = extractUsername(token);
            return username.equals(userDetails.getUsername()) && !isTokenExpired(token);
        } catch (JwtException | IllegalArgumentException e) {
            return false;
        }
    }

    public long getAccessTokenExpirationMs() {
        return accessTokenExpirationMs;
    }

    public long getRefreshTokenExpirationMs() {
        return refreshTokenExpirationMs;
    }

    private String generateToken(Map<String, Object> extraClaims, UserDetails userDetails, long expirationMs) {
        return Jwts.builder()
                .claims(extraClaims)
                .subject(userDetails.getUsername())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + expirationMs))
                .signWith(signingKey, Jwts.SIG.HS512)
                .compact();
    }

    private <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        // Hardcoded algorithm verification — rejects 'none' algorithm automatically
        // because we specify the exact signing key for verification
        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private boolean isTokenExpired(String token) {
        return extractClaim(token, Claims::getExpiration).before(new Date());
    }

    /**
     * Generates a Base64-encoded random secret suitable for JWT_SECRET_KEY env var.
     * Utility for initial setup only.
     */
    public static String generateSecretKeyBase64() {
        byte[] bytes = new byte[64];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }
}

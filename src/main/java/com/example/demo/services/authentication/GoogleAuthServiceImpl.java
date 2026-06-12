package com.example.demo.services.authentication;

import com.example.demo.dto.Auth.AuthResponse;
import com.example.demo.models.Role;
import com.example.demo.models.User;
import com.example.demo.models.RefreshToken;
import com.example.demo.repositories.UserRepository;
import com.example.demo.security.JwtService;
import com.example.demo.services.RefreshTokenService;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

import java.util.Map;
import java.util.UUID;
import java.util.logging.Logger;

@Service
public class GoogleAuthServiceImpl implements GoogleAuthService {

    private static final Logger logger = Logger.getLogger(GoogleAuthServiceImpl.class.getName());

    private static final String GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
    private static final String GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo";

    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final RestTemplate restTemplate;

    @Value("${spring.security.oauth2.client.registration.google.client-id}")
    private String clientId;

    @Value("${spring.security.oauth2.client.registration.google.client-secret}")
    private String clientSecret;

    @Value("${app.google.redirect-uri}")
    private String redirectUri;

    public GoogleAuthServiceImpl(
            UserRepository userRepository,
            JwtService jwtService,
            RefreshTokenService refreshTokenService) {
        this.userRepository = userRepository;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.restTemplate = new RestTemplate();
    }

    @Override
    @Transactional
    public AuthResponse handleGoogleCallback(String code) {
        // Step 1: Exchange authorization code for tokens
        Map<String, Object> tokenResponse = exchangeCodeForTokens(code);
        String accessToken = (String) tokenResponse.get("access_token");

        if (accessToken == null || accessToken.isBlank()) {
            throw new IllegalStateException("Failed to obtain access token from Google");
        }

        // Step 2: Fetch user info from Google
        Map<String, Object> userInfo = fetchGoogleUserInfo(accessToken);
        String googleId = (String) userInfo.get("sub");
        String email = (String) userInfo.get("email");
        Boolean emailVerified = (Boolean) userInfo.get("email_verified");

        if (googleId == null || email == null) {
            throw new IllegalStateException("Failed to retrieve user information from Google");
        }

        if (emailVerified == null || !emailVerified) {
            throw new IllegalStateException("Google email is not verified");
        }

        // Step 3: Find or create user
        User user = findOrCreateUser(googleId, email);

        // Step 4: Revoke existing tokens and generate new ones
        refreshTokenService.revokeAllUserTokens(user);

        UserDetails userDetails = org.springframework.security.core.userdetails.User.builder()
                .username(user.getUsername())
                .password(user.getPassword() != null ? user.getPassword() : "")
                .authorities("ROLE_" + user.getRole().name())
                .build();

        String jwtAccessToken = jwtService.generateAccessToken(userDetails);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user);

        logger.info("Google SSO login successful for user");

        return AuthResponse.builder()
                .accessToken(jwtAccessToken)
                .refreshToken(refreshToken.getToken())
                .expiresIn(jwtService.getAccessTokenExpirationMs() / 1000)
                .build();
    }

    /**
     * Exchanges the authorization code for an access token using Google's token endpoint.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> exchangeCodeForTokens(String code) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);

        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add("code", code);
        params.add("client_id", clientId);
        params.add("client_secret", clientSecret);
        params.add("redirect_uri", redirectUri);
        params.add("grant_type", "authorization_code");

        HttpEntity<MultiValueMap<String, String>> request = new HttpEntity<>(params, headers);

        ResponseEntity<Map> response = restTemplate.exchange(
                GOOGLE_TOKEN_URL,
                HttpMethod.POST,
                request,
                Map.class
        );

        if (response.getBody() == null) {
            throw new IllegalStateException("Empty response from Google token endpoint");
        }

        return response.getBody();
    }

    /**
     * Fetches user profile information from Google's userinfo endpoint.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> fetchGoogleUserInfo(String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(accessToken);

        HttpEntity<Void> request = new HttpEntity<>(headers);

        ResponseEntity<Map> response = restTemplate.exchange(
                GOOGLE_USERINFO_URL,
                HttpMethod.GET,
                request,
                Map.class
        );

        if (response.getBody() == null) {
            throw new IllegalStateException("Empty response from Google userinfo endpoint");
        }

        return response.getBody();
    }

    /**
     * Finds an existing user by Google ID or creates a new one.
     * If an account with the same email already exists (registered via password),
     * the Google ID is linked to that account.
     */
    private User findOrCreateUser(String googleId, String email) {
        // Try to find by Google ID first
        return userRepository.findByGoogleId(googleId)
                .orElseGet(() -> {
                    // Check if a user with this email already exists (password-registered)
                    return userRepository.findByEmail(email)
                            .map(existingUser -> {
                                // Link Google account to existing user
                                existingUser.setGoogleId(googleId);
                                return userRepository.save(existingUser);
                            })
                            .orElseGet(() -> {
                                // Create a brand-new SSO user
                                String username = generateUniqueUsername(email);
                                User newUser = User.builder()
                                        .username(username)
                                        .email(email)
                                        .googleId(googleId)
                                        .password(null)
                                        .role(Role.USER)
                                        .build();
                                return userRepository.save(newUser);
                            });
                });
    }

    /**
     * Generates a unique username from the email prefix.
     * Appends a short random suffix if the base username is already taken.
     */
    private String generateUniqueUsername(String email) {
        String baseUsername = email.split("@")[0];
        // Truncate to fit the 50-char column limit with room for suffix
        if (baseUsername.length() > 42) {
            baseUsername = baseUsername.substring(0, 42);
        }

        String username = baseUsername;
        while (userRepository.existsByUsername(username)) {
            String suffix = UUID.randomUUID().toString().substring(0, 6);
            username = baseUsername + "_" + suffix;
        }
        return username;
    }
}

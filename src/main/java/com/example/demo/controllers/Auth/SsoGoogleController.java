package com.example.demo.controllers.Auth;

import com.example.demo.dto.Auth.ApiResponse;
import com.example.demo.dto.Auth.AuthResponse;
import com.example.demo.services.authentication.GoogleAuthService;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

@RestController
@RequestMapping("/api/auth/sso/google")
public class SsoGoogleController {

    private final GoogleAuthService googleAuthService;

    @Value("${spring.security.oauth2.client.registration.google.client-id}")
    private String clientId;

    @Value("${app.google.redirect-uri}")
    private String redirectUri;

    @Value("${spring.security.oauth2.client.registration.google.scope:openid,email,profile}")
    private String scope;

    public SsoGoogleController(GoogleAuthService googleAuthService) {
        this.googleAuthService = googleAuthService;
    }

    /**
     * Returns the Google OAuth2 authorization URL.
     * The frontend should redirect users to this URL to start the SSO flow.
     */
    @GetMapping("/login")
    public ResponseEntity<ApiResponse<Map<String, String>>> getGoogleLoginUrl() {
        String authUrl = "https://accounts.google.com/o/oauth2/v2/auth"
                + "?client_id=" + URLEncoder.encode(clientId, StandardCharsets.UTF_8)
                + "&redirect_uri=" + URLEncoder.encode(redirectUri, StandardCharsets.UTF_8)
                + "&response_type=code"
                + "&scope=" + URLEncoder.encode(scope.replace(",", " "), StandardCharsets.UTF_8)
                + "&access_type=offline"
                + "&prompt=consent";

        Map<String, String> data = Map.of("authUrl", authUrl);
        return ResponseEntity.ok(ApiResponse.success("Google login URL generated", data));
    }

    /**
     * Handles the callback from Google after user authorization.
     * Exchanges the authorization code for tokens and authenticates the user.
     */
    @GetMapping("/callback")
    public ResponseEntity<ApiResponse<AuthResponse>> googleCallback(@RequestParam("code") String code) {
        AuthResponse authResponse = googleAuthService.handleGoogleCallback(code);
        return ResponseEntity.ok(ApiResponse.success("Login successful", authResponse));
    }
}

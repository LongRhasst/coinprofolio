package com.example.demo.services.authentication;

import com.example.demo.dto.Auth.AuthResponse;

public interface GoogleAuthService {
    AuthResponse handleGoogleCallback(String code);
}

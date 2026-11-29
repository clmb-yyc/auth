package com.clmb.auth.authentication;

import com.clmb.auth.account.User;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public final class LoginPrincipal extends org.springframework.security.core.userdetails.User {
    private final UUID userId;
    private final Instant passwordChangedAt;

    public LoginPrincipal(User account) {
        super(account.getUsername(), account.getPasswordHash(), List.of());
        userId = account.getId();
        passwordChangedAt = account.getPasswordChangedAt();
    }

    public UUID userId() {
        return userId;
    }

    public Instant passwordChangedAt() {
        return passwordChangedAt;
    }
}

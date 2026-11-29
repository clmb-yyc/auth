package com.clmb.auth.account;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

public interface UserRepo extends JpaRepository<User, UUID> {
    @Transactional(readOnly = true)
    User findByUsername(String username);

    boolean existsByEmail(String email);

    @Modifying
    @Query("""
            update User u
            set u.lastLoginAt = :at, u.updatedAt = :at
            where u.id = :id
              and u.disabledAt is null
              and u.passwordChangedAt is not distinct from :passwordChangedAt
            """)
    int recordVerifiedLogin(UUID id, Instant passwordChangedAt, Instant at);
}

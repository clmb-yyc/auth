package com.clmb.auth.tokens;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Component
public class AccessTokenIssuer {
    private static final String ISSUER = "clmb-auth";
    private static final Duration DEFAULT_TTL = Duration.ofMinutes(15);
    private static final Duration MAX_TTL = Duration.ofHours(2);

    private final JwtEncoder jwtEncoder;
    private final Duration tokenTtl;

    public AccessTokenIssuer(JwtEncoder jwtEncoder,
                             @Value("${auth.jwt.access-token-ttl}") Duration tokenTtl) {
        if (tokenTtl.compareTo(DEFAULT_TTL) < 0 || tokenTtl.compareTo(MAX_TTL) > 0) {
            throw new IllegalArgumentException("AUTH_ACCESS_TOKEN_TTL must be between 15 minutes and 2 hours");
        }
        this.jwtEncoder = jwtEncoder;
        this.tokenTtl = tokenTtl;
    }

    public Jwt issue(UUID userId, String username, Instant now) {
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(ISSUER)
                .subject(userId.toString())
                .issuedAt(now)
                .expiresAt(now.plus(tokenTtl))
                .claim("preferred_username", username)
                .build();
        return jwtEncoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims));
    }
}

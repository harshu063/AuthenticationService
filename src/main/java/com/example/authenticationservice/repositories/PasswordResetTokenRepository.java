package com.example.authenticationservice.repositories;

import com.example.authenticationservice.models.PasswordResetToken;
import com.example.authenticationservice.models.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface PasswordResetTokenRepository extends JpaRepository<PasswordResetToken, Long> {
    Optional<PasswordResetToken> findByUser(User user);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select token from PasswordResetToken token join fetch token.user where token.tokenHash = :hash")
    Optional<PasswordResetToken> findByHashForUpdate(String hash);

    Optional<PasswordResetToken> findByTokenHash(String tokenHash);
}

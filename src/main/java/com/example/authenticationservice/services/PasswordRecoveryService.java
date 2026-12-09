package com.example.authenticationservice.services;

import com.example.authenticationservice.models.PasswordResetToken;
import com.example.authenticationservice.models.User;
import com.example.authenticationservice.repositories.PasswordResetTokenRepository;
import com.example.authenticationservice.repositories.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;

@Service
public class PasswordRecoveryService {
    private static final Logger logger = LoggerFactory.getLogger(PasswordRecoveryService.class);
    private static final Duration TOKEN_LIFETIME = Duration.ofMinutes(20);
    private static final Duration REQUEST_COOLDOWN = Duration.ofMinutes(1);

    private final UserRepository users;
    private final PasswordResetTokenRepository tokens;
    private final PasswordEncoder passwords;
    private final JavaMailSender mail;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final String issuer;
    private final String from;

    public PasswordRecoveryService(UserRepository users, PasswordResetTokenRepository tokens,
                                   PasswordEncoder passwords, JavaMailSender mail, Clock clock,
                                   @Value("${auth.issuer}") String issuer,
                                   @Value("${auth.recovery.from}") String from) {
        this.users = users;
        this.tokens = tokens;
        this.passwords = passwords;
        this.mail = mail;
        this.clock = clock;
        this.issuer = issuer;
        this.from = from;
    }

    @Transactional
    public void requestReset(String email) {
        if (email == null || email.length() > 320) return;
        users.findByEmail(email.trim().toLowerCase(Locale.ROOT)).ifPresent(user -> {
            Instant now = clock.instant();
            PasswordResetToken record = tokens.findByUser(user).orElseGet(PasswordResetToken::new);
            if (record.getUsedAt() == null && record.getCreatedAt() != null &&
                    record.getCreatedAt().plus(REQUEST_COOLDOWN).isAfter(now)) return;

            byte[] bytes = new byte[32];
            random.nextBytes(bytes);
            String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
            record.setUser(user);
            record.setTokenHash(hash(raw));
            record.setCreatedAt(now);
            record.setExpiresAt(now.plus(TOKEN_LIFETIME));
            record.setUsedAt(null);
            tokens.saveAndFlush(record);

            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(user.getEmail());
            message.setSubject("Reset your Event Noti password");
            message.setText("Use this link within 20 minutes to reset your password:\n\n"
                    + issuer + "/reset-password?token=" + raw
                    + "\n\nIf you did not request this, you can ignore this message.");
            try {
                mail.send(message);
            } catch (MailException exception) {
                record.setUsedAt(now);
                logger.warn("Password recovery email delivery failed");
            }
        });
    }

    @Transactional(readOnly = true)
    public boolean isValid(String raw) {
        if (raw == null || !raw.matches("[A-Za-z0-9_-]{43}")) return false;
        return tokens.findByTokenHash(hash(raw))
                .filter(token -> token.getUsedAt() == null && token.getExpiresAt().isAfter(clock.instant()))
                .isPresent();
    }

    @Transactional
    public boolean resetPassword(String raw, String password) {
        if (raw == null || !raw.matches("[A-Za-z0-9_-]{43}") || password == null ||
                password.length() < 12 || password.length() > 128) return false;
        return tokens.findByHashForUpdate(hash(raw)).filter(token ->
                token.getUsedAt() == null && token.getExpiresAt().isAfter(clock.instant()))
                .map(token -> {
                    User user = token.getUser();
                    user.setPassword(passwords.encode(password));
                    users.save(user);
                    token.setUsedAt(clock.instant());
                    return true;
                }).orElse(false);
    }

    private static String hash(String raw) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(raw.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}

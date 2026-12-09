package com.example.authenticationservice;

import com.example.authenticationservice.models.PasswordResetToken;
import com.example.authenticationservice.models.User;
import com.example.authenticationservice.repositories.PasswordResetTokenRepository;
import com.example.authenticationservice.repositories.UserRepository;
import com.example.authenticationservice.services.PasswordRecoveryService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class PasswordRecoveryServiceTests {
    private UserRepository users;
    private PasswordResetTokenRepository tokens;
    private PasswordEncoder encoder;
    private JavaMailSender mail;
    private PasswordRecoveryService recovery;
    private final Instant now = Instant.parse("2026-01-01T12:00:00Z");

    @BeforeEach
    void setUp() {
        users = mock(UserRepository.class);
        tokens = mock(PasswordResetTokenRepository.class);
        encoder = mock(PasswordEncoder.class);
        mail = mock(JavaMailSender.class);
        recovery = new PasswordRecoveryService(users, tokens, encoder, mail,
                Clock.fixed(now, ZoneOffset.UTC), "http://localhost:8081", "no-reply@example.test");
    }

    @Test
    void unknownEmailDoesNotSendMail() {
        when(users.findByEmail("unknown@example.test")).thenReturn(Optional.empty());
        recovery.requestReset(" UNKNOWN@example.test ");
        verifyNoInteractions(mail, tokens);
    }

    @Test
    void requestStoresOnlyHashAndSendsShortLivedLink() {
        User user = new User();
        user.setEmail("person@example.test");
        when(users.findByEmail(user.getEmail())).thenReturn(Optional.of(user));
        when(tokens.findByUser(user)).thenReturn(Optional.empty());
        when(tokens.saveAndFlush(any())).thenAnswer(call -> call.getArgument(0));

        recovery.requestReset("PERSON@example.test");

        ArgumentCaptor<PasswordResetToken> saved = ArgumentCaptor.forClass(PasswordResetToken.class);
        verify(tokens).saveAndFlush(saved.capture());
        ArgumentCaptor<SimpleMailMessage> sent = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mail).send(sent.capture());
        String link = sent.getValue().getText();
        assertThat(link).contains("http://localhost:8081/reset-password?token=");
        assertThat(saved.getValue().getTokenHash()).matches("[0-9a-f]{64}");
        assertThat(link).doesNotContain(saved.getValue().getTokenHash());
        assertThat(saved.getValue().getExpiresAt()).isEqualTo(now.plusSeconds(1200));
    }

    @Test
    void consumedTokenCannotChangePasswordTwice() {
        User user = new User();
        PasswordResetToken token = new PasswordResetToken();
        token.setUser(user);
        token.setExpiresAt(now.plusSeconds(60));
        String raw = "a".repeat(43);
        when(tokens.findByHashForUpdate(any())).thenReturn(Optional.of(token));
        when(encoder.encode("new-long-password")).thenReturn("encoded");

        assertThat(recovery.resetPassword(raw, "new-long-password")).isTrue();
        assertThat(user.getPassword()).isEqualTo("encoded");
        assertThat(recovery.resetPassword(raw, "new-long-password")).isFalse();
        verify(encoder, times(1)).encode(any());
    }
}

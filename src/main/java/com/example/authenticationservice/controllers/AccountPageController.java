package com.example.authenticationservice.controllers;

import com.example.authenticationservice.dtos.SignUpRequestDto;
import com.example.authenticationservice.exceptions.UserAlreadyExistsException;
import com.example.authenticationservice.services.AuthService;
import com.example.authenticationservice.services.PasswordRecoveryService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.stereotype.Controller;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class AccountPageController {
    private final AuthService authService;
    private final PasswordRecoveryService recoveryService;
    @Value("${auth.frontend-url}")
    private String frontendUrl;

    @ModelAttribute("frontendUrl")
    String frontendUrl() { return frontendUrl; }

    public AccountPageController(AuthService authService, PasswordRecoveryService recoveryService) {
        this.authService = authService;
        this.recoveryService = recoveryService;
    }

    @GetMapping("/login")
    String login() { return "login"; }

    @GetMapping("/signup")
    String signup(Model model) {
        model.addAttribute("signup", new SignUpRequestDto());
        return "signup";
    }

    @PostMapping("/signup")
    String signup(@Valid @ModelAttribute("signup") SignUpRequestDto signup, BindingResult errors) {
        if (errors.hasErrors()) return "signup";
        try {
            authService.signUp(signup.getEmail(), signup.getPassword());
        } catch (UserAlreadyExistsException exception) {
            errors.rejectValue("email", "account.exists", "An account already exists for this email.");
            return "signup";
        }
        return "redirect:/login?registered";
    }

    @GetMapping("/forgot-password")
    String forgotPassword() { return "forgot-password"; }

    @PostMapping("/forgot-password")
    String forgotPassword(@RequestParam @NotBlank @Email @Size(max = 320) String email) {
        recoveryService.requestReset(email);
        return "redirect:/forgot-password?sent";
    }

    @GetMapping("/reset-password")
    String resetPassword(@RequestParam String token, Model model) {
        model.addAttribute("token", token);
        model.addAttribute("valid", recoveryService.isValid(token));
        return "reset-password";
    }

    @PostMapping("/reset-password")
    String resetPassword(@RequestParam String token, @RequestParam String password, Model model) {
        if (password.length() < 12 || password.length() > 128) {
            model.addAttribute("token", token);
            model.addAttribute("valid", true);
            model.addAttribute("error", "Use a password between 12 and 128 characters.");
            return "reset-password";
        }
        if (!recoveryService.resetPassword(token, password)) {
            model.addAttribute("valid", false);
            return "reset-password";
        }
        return "redirect:/login?reset";
    }
}

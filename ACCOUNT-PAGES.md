# Account pages

The authorization service renders `/login`, `/signup`, `/forgot-password`, and `/reset-password` itself, so the OIDC redirect stays on the same origin as the sign-in form. The existing JSON `POST /api/v1/auth/registrations` remains available. Sign-up creates a USER account and returns to sign-in; existing OIDC saved requests continue after sign-in.

The custom login route and Thymeleaf CSRF integration follow the [Spring Security form-login](https://docs.spring.io/spring-security/reference/servlet/authentication/passwords/form.html) and [CSRF](https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html) references. SMTP and finite timeouts follow the [Spring Boot 3.4 email reference](https://docs.spring.io/spring-boot/3.4/reference/io/email.html).

Password recovery issues a 32-byte random, 20-minute, single-use link. Only its SHA-256 hash is stored in MySQL (`V4__password_reset_tokens.sql`). The form returns the same message for known and unknown emails. A user can request another link after one minute. Passwords must be 12–128 characters. Browser forms retain CSRF protection.

## Local email

Run `docker compose -f compose.mailpit.yml up -d` from this repository, then start the service with `AUTH_SMTP_HOST=localhost` and `AUTH_SMTP_PORT=1025` (the defaults). Recovery emails appear at <http://localhost:8025>. Mailpit is for local testing only; do not use it for production email.

For deployment, configure `AUTH_SMTP_HOST`, `AUTH_SMTP_PORT`, `AUTH_SMTP_USERNAME`, `AUTH_SMTP_PASSWORD`, `AUTH_SMTP_AUTH`, `AUTH_SMTP_STARTTLS`, `AUTH_RECOVERY_FROM`, `AUTH_ISSUER_URI`, `AUTH_FRONTEND_URL`, and `AUTH_COOKIE_SECURE=true` through secret/config management. Do not commit the values. Expose the authorization service over HTTPS. The issuer URL must be the public origin that receives reset links.

## Production follow-ups

- Add shared IP/email rate limiting at the edge. The one-minute per-account cooldown does not stop distributed abuse.
- Revoke active OAuth authorizations and sessions on password reset. Updating the password currently blocks new logins but does not invalidate existing access tokens.
- Add mail-delivery monitoring and an asynchronous delivery queue; synchronous SMTP can delay recovery responses. Confirm no account-enumeration timing signal under load.

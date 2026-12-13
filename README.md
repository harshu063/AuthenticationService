# Authentication Service

The Java 21 / Spring Boot 3.4 OIDC issuer and account service for Event Noti.

## Table of contents

- [What does this service do?](#what-does-this-service-do)
- [Services in this project](#services-in-this-project)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [How to run](#how-to-run)
- [Verification](#verification)
- [Current scope](#current-scope)
- [Author](#author)

## What does this service do?

It registers users (`POST /api/v1/auth/registrations`), serves sign-in/sign-up/recovery pages, issues OIDC tokens, and publishes signing keys for resource servers. Password recovery uses a time-limited single-use link; only its hash is stored. Browser sign-in is handled here after the gateway redirects to the issuer. See [account-page details](ACCOUNT-PAGES.md).

## Services in this project

| Repository | Responsibility |
| --- | --- |
| [API-GATEWAY](https://github.com/harshu063/API-GATEWAY) | Public routing, bearer-token enforcement, optional browser OIDC session. |
| [AuthenticationService](https://github.com/harshu063/AuthenticationService) | OIDC issuer, accounts, registration, sign-in and password recovery. |
| [products-categories-service](https://github.com/harshu063/products-categories-service) | Catalog products/categories backed by MySQL. |
| [order-service](https://github.com/harshu063/order-service) | Customer orders, idempotent creation, order state. |
| [PaymentService](https://github.com/harshu063/PaymentService) | Payment attempts, Stripe checkout/webhooks, payment events. |
| [notification-service](https://github.com/harshu063/notification-service) | Kafka event intake and durable notification inbox; channel delivery is planned. |
| [service-discovery](https://github.com/harshu063/service-discovery) | Optional Eureka service registry. |
| [event-noti-frontend](https://github.com/harshu063/event-noti-frontend) | Browser workspace and operations-console UI. |

## Getting started

Install Java 21, Docker, and configure a MySQL database. Keep a signing JWK file and all client/DB secrets outside Git. Start MySQL before the application; start [Mailpit](compose.mailpit.yml) to receive local password-reset mail.

```powershell
git clone https://github.com/harshu063/AuthenticationService.git
cd AuthenticationService
docker compose -f compose.mailpit.yml up -d
.\mvnw.cmd test
```

## Configuration

Use [`.env.example`](.env.example) for the base key list. Important settings:

| Setting | Purpose |
| --- | --- |
| `AUTH_DB_URL`, `AUTH_DB_USERNAME`, `AUTH_DB_PASSWORD` | MySQL connection; Flyway owns schema migrations. |
| `AUTH_SERVER_PORT`, `AUTH_ISSUER_URI` | Port (default 8081) and public issuer URL. |
| `AUTH_JWK_SET_LOCATION` | Signing-key file location; required. |
| `AUTH_BOOTSTRAP_CLIENT_ENABLED`, `AUTH_OIDC_CLIENT_SECRET`, `AUTH_OIDC_REDIRECT_URI` | Gateway browser client registration. |
| `AUTH_SMTP_HOST`, `AUTH_SMTP_PORT`, `AUTH_RECOVERY_FROM` | Recovery mail; local Mailpit defaults to 1025. |
| `AUTH_FRONTEND_URL`, `AUTH_COOKIE_SECURE` | Frontend link and HTTPS cookie setting. |

Production SMTP also needs authenticated/TLS settings and provider credentials from secret management; see [account-page configuration](ACCOUNT-PAGES.md).

## How to run

After setting required environment variables in the shell:

```powershell
.\mvnw.cmd spring-boot:run
```

Open `http://localhost:8081/login`, `/signup`, or `/forgot-password`. The OIDC discovery document is at `http://localhost:8081/.well-known/openid-configuration`.

## Verification

```powershell
.\mvnw.cmd test
curl.exe -i http://localhost:8081/.well-known/openid-configuration
```

Database integration tests use Testcontainers and require Docker.

## Current scope

The authorization server, account pages, and recovery flow are implemented. Before production use, add shared rate limiting and revoke active sessions/authorizations on password reset; existing access tokens are not immediately invalidated.

## Author

Harsh Gehlot

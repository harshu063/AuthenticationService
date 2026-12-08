# Operations console OIDC client

Set `AUTH_BOOTSTRAP_CLIENT_ENABLED=true` and provide a non-committed `AUTH_OIDC_CLIENT_SECRET` matching the API Gateway. The `platform-bff` client is confidential, uses authorization code with PKCE, and has `openid`, `profile`, `email`, and `catalog.read` scopes. Its local redirect is `http://localhost:8080/login/oauth2/code/platform-bff`; the post-logout redirect is `http://localhost:5173/`. Override `AUTH_OIDC_REDIRECT_URI` and `AUTH_OIDC_POST_LOGOUT_REDIRECT_URI` for HTTPS deployments.

Startup reconciles the persisted client scopes and redirects but preserves its existing hashed secret. Changing the actual secret requires an explicit rotation procedure. See the API Gateway's browser-session decision for session storage and CSRF behavior.

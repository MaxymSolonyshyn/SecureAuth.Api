# SecureAuth.Api

[![CI](https://github.com/MaxymSolonyshyn/SecureAuth.Api/actions/workflows/ci.yml/badge.svg)](https://github.com/MaxymSolonyshyn/SecureAuth.Api/actions/workflows/ci.yml)
![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An authentication and authorization API built with ASP.NET Core (.NET 10). It covers the full
account lifecycle: registration with email confirmation, password and Google sign-in, refresh
token rotation, password reset, email change, roles and user administration.

The goal is a backend that stays correct under concurrent requests and doesn't leak who has an
account, not only one that works on the happy path. 180 integration tests cover the flows, the
security edge cases and the races.

## Highlights

- **Refresh token rotation with reuse detection.** Refresh tokens live in an httpOnly,
  `SameSite=Strict` cookie, are stored as SHA-256 hashes and rotate on every use. A token is
  claimed with one atomic `UPDATE`, so two parallel refreshes can't both succeed. Presenting an
  already used token revokes the whole session, and every session has a hard lifetime cap.
- **Access tokens that can be revoked.** Each JWT carries a hash of the user's security stamp,
  checked on every request. A password, email or role change, or a ban, invalidates every
  access token at once instead of when it expires.
- **No account enumeration.** Public endpoints answer the same way for known and unknown
  emails. Emails are sent by a background queue, so response times don't depend on whether
  a message was sent, and the password check runs against a dummy hash for unknown users.
- **Verification codes done carefully.** 6-digit codes are stored as HMACs (key derived with
  HKDF), bound to the user, the purpose and the target address. Attempts are reserved atomically
  before comparison, with an attempt limit and a resend cooldown.
- **Defense in depth.** Lockout, per-IP and per-user rate limits, a secure-by-default
  authorization fallback policy, strict email validation and HTML encoding in emails,
  ProblemDetails errors without internal details, masked emails in logs.
- **Administration.** Paged user search, role changes and bans behind policies, plus a root
  administrator seeded from configuration that can't be demoted, banned or deleted.

## Stack

.NET 10 · ASP.NET Core Identity · JWT Bearer · EF Core 9 · MySQL (Pomelo) · FluentValidation ·
Resend + Microsoft.Extensions.Http.Resilience · xUnit · WebApplicationFactory · Testcontainers ·
Docker · GitHub Actions

EF Core is pinned to 9.x until Pomelo ships a provider for EF Core 10.

## How sign-in and refresh work

```mermaid
sequenceDiagram
    participant C as Client
    participant A as API
    participant D as Database

    C->>A: POST /api/account/login (email, password)
    A->>D: check password, lockout, ban
    A->>D: store SHA-256(refresh token), new session family
    A-->>C: access token (JWT, 15 min) + refresh token cookie (httpOnly)

    C->>A: GET /api/account/me (Bearer JWT)
    A->>D: user exists, not banned, security stamp matches
    A-->>C: 200

    C->>A: POST /api/account/refresh-token (cookie)
    A->>D: atomically mark the old token used
    alt token was unused
        A->>D: store the next token in the same family
        A-->>C: new access token + new cookie
    else token was already used (reuse)
        A->>D: revoke the whole family
        A-->>C: 401
    end
```

## Features

**Accounts**
- Registration with email confirmation by a 6-digit code, and code resend.
- Sign-in with a password or with Google (ID token); a Google sign-in for the same address lands
  on the same account.
- Password reset by code, password change, and setting a password on a Google-only account.
- Two-step email change: the code goes to the new address, a notice goes to the old one.
- Profile and delivery address; account deletion that requires re-authentication.

**Security**
- Short-lived access token plus a rotating refresh token, with a session limit
  (`Jwt:MaxSessionDays`) and a short leeway for parallel tabs (`Jwt:RefreshTokenReuseLeewaySeconds`).
- Security-stamp check on every request; banned users are rejected immediately.
- Lockout after failed sign-ins, answered like a wrong password so it does not reveal the account;
  rate limiting per IP on public endpoints and per user on
  sensitive account actions; trusted reverse proxies for the real client IP.
- Expired tokens and codes are cleaned up by a background service.

## Project layout

```
SecureAuth.Api.slnx
src/SecureAuth.Api/
  Authorization/     # policies, access token validation
  Controllers/       # AccountController, AdminUsersController
  Services/          # AuthService, ProfileService, SessionService, VerificationCodeService,
                     # UserAdminService, TokenService, email queue and sender, token cleanup
  Models/ DTOs/ ResponseDTOs/ Validators/ Data/ Migrations/ Middleware/
  SecureAuth.Api.http # ready-made requests for every endpoint
tests/SecureAuth.Api.Tests/   # integration tests (SQLite) + MySQL migration test (Docker)
Dockerfile, docker-compose.yml, .env.example
```

## Running

### Docker Compose (API + MySQL)

```bash
cp .env.example .env      # fill in every <...>
docker compose up --build
```

The API listens on `http://localhost:8080` and applies migrations on startup. Data Protection keys
are kept in the `dataprotection-keys` volume; HTTPS is expected to end at a reverse proxy. Health check:
`GET http://localhost:8080/health`. With an empty `Resend__ApiKey` in Development, emails with
their codes are written to the container log.

### Locally

Requires the .NET 10 SDK and MySQL.

```bash
cp src/SecureAuth.Api/appsettings.Local.example.json src/SecureAuth.Api/appsettings.Local.json
# fill in the connection string, Jwt:Key and, optionally, RootAdmin

dotnet build
dotnet run --project src/SecureAuth.Api
```

The `http` profile listens on `http://localhost:5235`. In Development, Swagger UI (`/swagger`)
and the OpenAPI document (`/openapi/v1.json`) are available. Apply migrations with
`dotnet ef database update --project src/SecureAuth.Api` (needs the `dotnet-ef` tool) or set
`Database:MigrateOnStartup=true`.

### Tests

```bash
dotnet test
```

Integration tests host the app in memory with a file-based SQLite database, so MySQL is not
needed. The migration test runs against real MySQL through Testcontainers when Docker is
available and is skipped otherwise. CI runs both suites as separate jobs.

## Configuration and secrets

`appsettings.json` holds only non-secret defaults. Secrets go into `appsettings.Local.json`
(gitignored, read in Development only) or environment variables (`Jwt__Key`,
`ConnectionStrings__DefaultConnection` and so on).

| Key | Purpose |
|---|---|
| `ConnectionStrings:DefaultConnection` | MySQL connection string (secret) |
| `Jwt:Key`, `Jwt:Issuer`, `Jwt:Audience` | JWT signing and validation; key of at least 32 bytes (secret) |
| `Jwt:AccessTokenMinutes`, `Jwt:RefreshTokenDays`, `Jwt:MaxSessionDays` | token and session lifetimes |
| `Resend:ApiKey`, `Resend:FromEmail` | sending email; without a key, Development writes emails to the log |
| `Google:ClientId` | OAuth Client ID for Google sign-in (not a secret) |
| `RootAdmin:Email`, `RootAdmin:Password` | root administrator, created on first start (secret) |
| `Cors:AllowedOrigins` | frontend origins |
| `PasswordPolicy`, `Lockout`, `RateLimiting`, `EmailVerification` | password rules, lockout, limits, codes |
| `ReverseProxy:KnownProxies`, `KnownNetworks` | trusted proxies for the real client IP |
| `Database:MigrateOnStartup` | apply migrations on startup |
| `Database:MySqlVersion` | MySQL version the SQL is generated for (no connection needed at startup) |
| `DataProtection:KeysPath` | folder for Data Protection keys; Docker Compose mounts a volume there |
| `HttpsRedirection:Enabled` | turn off when TLS ends at a reverse proxy and the app listens only on HTTP |

The app refuses to start if a required key is missing or invalid.

## Endpoints

Examples of every request are in [`src/SecureAuth.Api/SecureAuth.Api.http`](src/SecureAuth.Api/SecureAuth.Api.http).

**Public** (`/api/account`): `POST register`, `confirm-email`, `resend-confirmation`, `login`,
`google-login`, `forgot-password`, `reset-password`, `refresh-token`, `logout`.

**Signed in** (`/api/account/me`):

| Method | Path | What it does |
|---|---|---|
| GET | `/me` | account details |
| PUT | `/me/profile`, `/me/address` | profile and address |
| PUT | `/me/password` | change password; returns a new session and signs out other devices |
| POST | `/me/password` | set a password on a Google-only account; returns a new session and signs out other devices |
| PUT | `/me/email` | request an email change (code goes to the new address) |
| POST | `/me/email/confirm` | confirm the new email; returns a new session |
| DELETE | `/me` | delete the account (password or a fresh Google token) |

`GET /health` reports the state of the app and the database.

## Frontend and cookies

The refresh token lives in an httpOnly cookie with `SameSite=Strict` and `Path=/api/account`.
The browser sends it only when the frontend and the API are on the same site (one registrable
domain, e.g. `app.example.com` and `api.example.com`). Add the frontend origin to
`Cors:AllowedOrigins` and call `/api/account/*` with `credentials: "include"`. If the frontend
is on a different domain, the cookie won't arrive and refresh won't work.

## Roles and administration

Roles: `User` (default), `Manager`, `Admin`. Every endpoint requires a signed-in user unless it
is explicitly marked `[AllowAnonymous]`. Policies: `ViewUsers` (Manager, Admin) and
`ManageUsers` (Admin).

| Method | Path | Policy |
|---|---|---|
| GET | `/api/admin/users?page=&pageSize=&search=` | ViewUsers |
| GET | `/api/admin/users/{id}` | ViewUsers |
| PUT | `/api/admin/users/{id}/roles` | ManageUsers |
| POST | `/api/admin/users/{id}/ban` | ManageUsers |
| DELETE | `/api/admin/users/{id}/ban` | ManageUsers |

An admin can't change their own roles or ban themselves, and another admin has to be demoted
before being banned. After a role change the user's old access token stops working at once, and
the next refresh issues a token with the new roles. A ban ends every session; it is separate from
lockout, so a password reset doesn't lift it.

**The root administrator** is created on first start from `RootAdmin:Email` and
`RootAdmin:Password`. It always keeps the Admin role and can be neither banned nor deleted, so the
system is never left without an admin. Once it exists the config is no longer read: the password
can be removed from config, and the root changes its own email and password like any other user.
If the configured email already belongs to an unconfirmed account, startup fails, because someone
may have registered that address in advance.

## Known limitations

- Rate-limit counters and the email queue are in memory: with several instances each one counts
  separately, and emails still queued when the process stops are lost (codes can be requested
  again).

## License

[MIT](LICENSE)

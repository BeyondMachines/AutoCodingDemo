# API Endpoint Inventory and Security Audit

## 1. Overview
This document provides a comprehensive inventory of all REST and GraphQL endpoints within the application. Each endpoint is categorized by its sensitivity, authentication requirements, and assigned rate-limiting tier to ensure system stability and security.

## 2. Rate Limit Tier Definitions

| Tier | Name | Limit (Burst/Window) | Purpose |
| :--- | :--- | :--- | :--- |
| **T0** | Public-Strict | 5 req / 1 min | Sensitive public actions (Login, Password Reset) |
| **T1** | Public-Standard | 60 req / 1 min | General public discovery and health checks |
| **T2** | Auth-Standard | 200 req / 1 min | Standard authenticated user operations |
| **T3** | Auth-Write | 50 req / 1 min | Resource creation/modification by users |
| **T4** | Admin-Restricted | 20 req / 1 min | Sensitive administrative management |
| **T5** | Internal-Only | Unlimited / VPC | Service-to-service communication |

## 3. REST API Inventory (v1)

| Method | Path | Auth Level | Sensitivity | Rate Limit Tier | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| GET | `/health` | Public | Low | T1 | Service health and heartbeat |
| POST | `/auth/login` | Public | High | T0 | User authentication; OAuth2 token endpoint; issues JWT |
| POST | `/auth/register` | Public | High | T0 | New user account creation |
| POST | `/auth/mfa/verify` | Pre-MFA Auth | Critical | T0 | Multi-factor authentication challenge (requires valid 1st-factor session) |
| GET | `/user/profile` | Authenticated | Medium | T2 | Retrieve current user profile |
| PATCH | `/user/profile` | Authenticated | Medium | T3 | Update profile details (validated) |
| GET | `/orders` | Authenticated | Medium | T2 | List user order history |
| POST | `/orders` | Authenticated | High | T3 | Process new transaction |
| GET | `/admin/audit-logs` | Admin | High | T4 | System-wide security audit trails |
| DELETE | `/admin/users/{id}` | Admin | Critical | T4 | Administrative account removal |

## 4. GraphQL API Inventory

| Path | Operation | Type | Auth Level | Sensitivity | Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/graphql` | `UserQuery` | Query | Authenticated | Medium | T2 | Complex user data retrieval |
| `/graphql` | `UpdateSettings` | Mutation | Authenticated | Medium | T3 | App configuration updates |
| `/graphql` | `SystemStats` | Query | Admin | High | T4 | Performance metrics |

## 5. Traffic Patterns & Scaling

*   **Peak Loads:** Observed daily between 09:00 - 11:00 UTC and 18:00 - 21:00 UTC.
*   **Bottlenecks:** `/orders` (POST) involves third-party payment gateway latency; `/admin/audit-logs` involves heavy database indexing.
*   **Caching Strategy:** GET endpoints for static resources (e.g., `/catalog`) utilize a 5-minute TTL at the CDN level.

## 6. Security Requirements

### Input Validation
*   All endpoints must implement strict schema validation (JSON Schema/Pydantic).
*   String inputs must be sanitized to prevent XSS and SQL Injection.
*   File uploads (if any) must be restricted by MIME type and scanned for malware.

### Authentication & Authorization
*   **JWT Management:** Use RS256 (Asymmetric) signing algorithm. The application must load the RSA private key from the `JWT_PRIVATE_KEY` environment variable and the public key from `JWT_PUBLIC_KEY`.
*   **Debug Mode:** The `FLASK_DEBUG` environment variable must be set to `0` and `app.run(debug=False)` must be enforced in production to prevent stack trace leakage.
*   **Password Hashing:** Use Werkzeug's default secure hashing (scrypt) with strong salt generation. Never store plaintext passwords.
*   **OAuth2 Compatibility:** The `/auth/login` endpoint is the authoritative token URL for all client integrations.

### Data Protection
*   **TLS:** Minimum TLS 1.2 required for all endpoints. TLS 1.3 is preferred.
*   **PII:** Personally Identifiable Information must be masked in logs and encrypted at rest.
*   **Headers:** Implement `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, and `X-Frame-Options: DENY`.

## 7. Change Management
New endpoints must be added to this inventory and reviewed by the Security Team before being promoted to the `main` branch. Rate limit thresholds are subject to adjustment based on real-time Prometheus metrics and anomaly detection alerts.
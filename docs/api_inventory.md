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
| POST | `/auth/login` | Public | High | T0 | User authentication; issues JWT |
| POST | `/auth/register` | Public | High | T0 | New user account creation |
| POST | `/auth/mfa/verify` | Public | Critical | T0 | Multi-factor authentication challenge |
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
*   **JWT Management:** Use RS256 signing algorithm. Secrets must be loaded from `APP_JWT_SECRET` environment variable.
*   **Debug Mode:** `DEBUG` flag in configuration must be set to `False` in production to prevent stack trace leakage.
*   **Password Hashing:** Use `scrypt` or `bcrypt` with a minimum work factor of 12. Never store plaintext passwords.

### Data Protection
*   **TLS:** Minimum TLS 1.2 required for all endpoints.
*   **PII:** Personally Identifiable Information must be masked in logs.
*   **Headers:** Implement `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `Strict-Transport-Security`.

## 7. Change Management
New endpoints must be added to this inventory and reviewed by the Security Team before being promoted to the `main` branch. Rate limit thresholds are subject to adjustment based on real-time Prometheus metrics and anomaly detection alerts.
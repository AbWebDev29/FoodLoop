# FoodLoop: An Expiry-Aware Database Application for Community Food Rescue

**Digital Assignment 2 · Database Applications · B.Tech CSE, third year**  
**Student:** [Your name] · **Institution:** [Your institution] · **Submission date:** 15 October 2026

## Abstract

FoodLoop is a role-based database application coordinating surplus-food listings from local businesses with community kitchens, shelters, and food banks. It combines coordinator-controlled split allocation, expiry management, shipment tracking, two-party PIN verification, and a SHA-256 chained audit trail. Donors, recipients, and coordinators receive role-specific views. SQLite constraints, triggers, and transaction handling protect important state changes.

## 1. Problem statement and social relevance

Edible food can become waste when a donor and a community organization cannot coordinate quickly enough. A basic directory or spreadsheet does not reliably represent expiry, quantity, recipient capacity, or whether an item has already been claimed. Duplicate claims and stale listings can undermine trust and waste volunteer time.

**Problem statement:** Design and implement a database application that records surplus-food offers and partner organizations, lets a coordinator assign a feasible quantity to an eligible recipient based on live capacity, and records the listing's lifecycle so that food rescue can be coordinated and summarized.

The prototype addresses food-waste reduction and community food access. It does not claim to measure citywide outcomes or certify food safety. Demo data is fictional and should not be used for real pickups.

## 2. Objectives and requirements

1. Model organizations, food listings, partial recipient allocations, and delivery status using a relational database.
2. Enforce referential integrity, valid lifecycle states, and positive quantities in the database.
3. Create listings through a frontend form and validate input on the server.
4. Let an administrator assign all or part of a listing to an active recipient while checking live capacity.
5. Let coordinators expire listings, verify pickup, mark shipments sent, and inspect current PINs and delivery status.
6. Let recipients confirm delivery so the coordinator's shipment view and impact totals update.

### Functional scope

Role-based donor listing, coordinator assignment and expiry controls, split shipments, pickup and delivery PIN verification, shipment tracking, recipient receipt confirmation, coordinator impact dashboard, audit history, and aggregate counters. The prototype uses a small fictional seed dataset.

### Non-functional scope

Readable interface, responsive layout, parameterized SQL, database constraints, clear API responses, and repeatable local setup. External identity providers and production deployment are outside scope.

## 3. Novel aspect and methodology

The novel aspect is a **coordinator-controlled, capacity-aware proof-of-delivery workflow**. Donors only publish surplus listings. A coordinator selects the recipient and quantity; the backend checks that the donation has enough unassigned quantity and the recipient has enough live capacity inside one `BEGIN IMMEDIATE` transaction. This supports split allocations without allowing two assignments to reserve the same stock or partner capacity.

Each assignment generates a distinct pickup PIN and delivery PIN. The pickup PIN verifies collection and advances the allocation from `claimed` to `in_transit`. The coordinator then records shipment dispatch (`shipped`). The recipient enters the delivery PIN to confirm receipt (`delivered`). Coordinators can inspect every allocation status and both current PINs; recipients can see only their assigned allocation and delivery PIN. PINs are stored as keyed HMAC digests for verification and Fernet-encrypted values for authorized coordinator retrieval. Coordinators can expire a listing with a reason; its outstanding allocations are cancelled and capacity reservations are released. SQL triggers reject invalid transitions and append audit events.

**Tamper-evident audit chain:** SQLite does not ship with a SHA-256 SQL function, so each application connection registers a small `sha256()` function. The `AFTER INSERT` audit trigger computes `SHA256(previous_hash || donation_id || timestamp)` and stores the previous hash and resulting digest. Update and delete triggers make populated audit rows append-only through normal database operations. A verification endpoint recomputes the chain from the zero-hash genesis value and reports the first invalid event. The chain is tamper-evident, not administrator-proof: someone able to replace the database and application can rewrite the chain.

## 4. Data model

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ DONATIONS : "donor creates"
    DONATIONS ||--o{ MATCHES : "split into allocations"
    ORGANIZATIONS ||--o{ MATCHES : "is selected"
    ORGANIZATIONS ||--o{ USERS : "linked accounts"
    DONATIONS ||--o{ AUDIT_EVENTS : "has history"
    ORGANIZATIONS {
      int id PK
      text name
      text kind
      text area
      real capacity_kg
      int active
    }
    USERS {
      int id PK
      text email
      text password_hash
      text role
      int organization_id FK
      int active
    }
    DONATIONS {
      int id PK
      int donor_id FK
      int recipient_id FK
      text title
      text category
      real quantity_kg
      text expiry_date
      text status
    }
    MATCHES {
      int id PK
      int donation_id FK
      int recipient_id FK
      real quantity_kg
      text status
      text pickup_pin_cipher
      text delivery_pin_cipher
      real score
      text pickup_pin_hash
      text delivery_pin_hash
      text pickup_verified_at
      text in_transit_at
      text shipped_at
      text delivery_verified_at
      text method
      text matched_at
    }
    AUDIT_EVENTS {
      int id PK
      int donation_id FK
      text event_type
      text occurred_at
      text prev_hash
      text event_hash
    }
```

**Rendered ER diagram:**

![FoodLoop entity relationship diagram](diagrams/foodloop-er-diagram.svg)

The diagram shows the implemented entities and their principal relationships. `donations.recipient_id` is retained as a legacy nullable field; current recipient assignments are represented by `matches`, which supports multiple recipients per donation. `audit_events.actor_user_id` records the actor ID, but the current schema does not declare it as a foreign key.

### Relations and normalization

- **Organizations**(`id`, `name`, `kind`, `area`, `capacity_kg`, `contact`, `active`, `created_at`)
- **Users**(`id`, `email`, `password_hash`, `role`, `organization_id`, `active`, `created_at`)
- **Donations**(`id`, `donor_id`, `recipient_id`, `title`, `category`, `quantity_kg`, `expiry_date`, `pickup_window`, `notes`, `status`, `created_at`, `claimed_at`, `delivered_at`)
- **Matches**(`id`, `donation_id`, `recipient_id`, `quantity_kg`, `status`, `method`, `score`, `pickup_pin_hash`, `delivery_pin_hash`, `pickup_pin_cipher`, `delivery_pin_cipher`, `pickup_verified_at`, `in_transit_at`, `shipped_at`, `delivery_verified_at`, `matched_at`, `delivered_at`)
- **AuditEvents**(`id`, `donation_id`, `actor_user_id`, `event_type`, `details`, `occurred_at`, `prev_hash`, `event_hash`)

Primary keys identify rows; foreign keys connect records. Organization details are not copied to each donation, avoiding update anomalies. Multiple match rows can allocate one donation across partners. Administrators create allocations directly as `claimed`. Claimed, in-transit, and shipped allocations reserve capacity; expiry cancellation releases reservations, and delivery releases partner capacity. User roles scope API and dashboard access to a linked organization. Passwords are salted PBKDF2-HMAC-SHA256 digests. PINs are never stored in plaintext. Checks and a transition trigger restrict organization kinds, lifecycle status, active flag, and positive quantities. Audit hash fields link events into a verifiable chain. Text dates use ISO `YYYY-MM-DD` format for consistent sorting/comparison. The modeled relations satisfy 3NF for descriptive data; audit hashes are intentionally stored integrity metadata.

## 5. Architecture and implementation

The sign-in page verifies a salted password digest and creates a signed Flask session. The server loads the account role and linked organization for each protected request. Donors see only their own listings; recipients see only their assigned allocations; coordinators receive system-wide metrics and audit data. Role-specific HTML/JavaScript dashboards call JSON APIs, and SQLite persists state in `food_rescue.db`. `schema.sql` defines constraints, indexes, and state/audit triggers; `seed.py` initializes demo users and fictional records.

**Stack:** Python 3, Flask, SQLite, HTML, CSS, JavaScript. No external service or API is needed.

### Important queries and indexes

The dashboard groups counts and delivered kilograms with aggregate subqueries, and joins donations with donor and recipient names. Assignment derives each listing’s unassigned quantity and each partner’s reserved capacity before inserting a coordinator-selected allocation. `idx_donations_status_expiry` supports active/expiry lookups; `idx_donations_donor` supports donor-specific views; `idx_org_kind_area_capacity` supports recipient selection; the two match indexes support capacity reservation and per-donation allocation history. Index usefulness should be confirmed with `EXPLAIN QUERY PLAN` on a larger generated dataset; at demo scale, no performance claim is made.

## 5.1 DBMS concepts demonstrated

| DBMS concept | How FoodLoop applies it |
|---|---|
| Relational modeling | Separates organizations, users, donations, allocations, and audit events into related tables. |
| Primary and foreign keys | IDs identify rows and connect donations to donors, allocations to donations and recipients, and users to organizations. |
| Integrity constraints | `NOT NULL`, `UNIQUE`, `CHECK`, and foreign-key constraints reject incomplete, duplicate, invalid, or orphaned records. |
| Normalization | Organization details live in `organizations` and are referenced by ID. Multiple `matches` rows represent split allocations without duplicating donation details. |
| Transactions / atomicity | Allocation and PIN-verified state changes use transactions so related updates commit or roll back together. |
| Concurrency control | `BEGIN IMMEDIATE` serializes coordinator assignment writers while they reserve partner capacity, reducing the chance of over-allocation. |
| Indexing | Composite and single-column indexes support status/expiry, donor, recipient, donation, and audit-history lookups. |
| Joins and subqueries | Dashboard queries join listings to organizations and calculate reserved capacity and per-donation allocation totals. |
| Aggregation | `COUNT`, `SUM`, and grouped queries produce impact totals such as delivered kilograms and active listings. |
| Triggers | Triggers enforce allocation state transitions, append audit events, hash new events, and block audit updates/deletions. |
| State-machine validation | The database permits only valid allocation transitions, such as `claimed → in_transit → shipped → delivered`. |
| Audit logging and hash chaining | Each audit event stores a previous hash and a SHA-256 digest derived from the previous hash, donation ID, and timestamp; verification recomputes the chain. |
| Role-scoped access | The application restricts donor, recipient, and coordinator API operations and result sets according to role and organization. This is enforced in the Flask layer, not by SQLite row-level security. |
| Secure credential storage | Passwords use salted PBKDF2-HMAC-SHA256 digests; verification PINs are stored as keyed HMAC digests and Fernet-encrypted for coordinator retrieval. |

### Operational workflow

The donor posts a listing. The coordinator assigns a quantity to a recipient and receives both PINs. The coordinator verifies pickup, marks the shipment as shipped, and the recipient confirms receipt using the delivery PIN. The coordinator can expire an active listing with a reason; open allocations are cancelled. SQL triggers append an audit event for each important change.
![FoodLoop operational workflow](diagrams/foodloop-workflow.svg)

```mermaid
flowchart LR
  A[Donor lists food] --> B[Coordinator assigns recipient and quantity]
  B --> C[claimed; pickup and delivery PINs created]
  C --> D[Coordinator verifies pickup PIN]
  D --> E[in_transit]
  E --> F[Coordinator marks shipped]
  F --> G[shipped]
  G --> H[Recipient confirms with delivery PIN]
  H --> I[delivered; admin view updates]
  A -. expiry decision .-> X[Coordinator marks expired]
  X --> Y[Cancel open allocations and release capacity]
  B -. SQL triggers .-> Z[Append hash-linked audit event]
  D -. SQL triggers .-> Z
  F -. SQL triggers .-> Z
  H -. SQL triggers .-> Z
  X -. SQL triggers .-> Z
```

### Data flow

Role-specific browser dashboards send authenticated requests to Flask. Flask checks the session, role, and organization scope, then validates operations and executes parameterized SQLite statements. Database constraints and triggers protect the stored state. The audit chain is written by triggers and can be checked through the audit verification endpoint. PINs are stored as HMAC hashes plus encrypted values; the coordinator can inspect both PINs while recipients see only their delivery PIN.

![FoodLoop data flow diagram](diagrams/foodloop-data-flow.svg)

```mermaid
flowchart LR
  D[Donor dashboard] -->|new listing| A[Flask API]
  R[Recipient dashboard] -->|delivery confirmation| A
  C[Coordinator dashboard] -->|assignment, expiry, pickup, shipping| A
  A -->|role-scoped queries and transactions| DB[(SQLite core tables)]
  DB -->|constraints and state triggers| T[Trigger-managed audit events]
  T --> H[SHA-256 hash chain]
  H -->|verify endpoint| A
  A -->|authorized dashboard data| D
  A -->|authorized dashboard data| R
  A -->|metrics and audit results| C
```

## 6. Results and demonstration

The implementation provides these demonstrable flows:

1. Sign in as a donor and publish a food listing.
2. Sign in as coordinator; assign all or part of the listing to an active recipient. Confirm invalid quantities and insufficient capacity are rejected.
3. Confirm both PINs appear in the coordinator allocation table; verify a wrong pickup PIN fails.
4. Verify pickup, then mark the allocation shipped. Confirm the coordinator view changes through `in_transit` and `shipped`.
5. Sign in as the assigned recipient and confirm receipt with the delivery PIN. Confirm the coordinator view updates to `delivered`.
6. Mark another active listing expired with a reason; confirm open allocations are cancelled and an audit event is added.
7. Verify the full audit chain.

The included seed consists of five fictional organizations and four listings dated around the assignment demo period. These are demonstration records, not evaluation measurements. Record actual observations from your run here before final submission:

| Observation | Measured result |
|---|---|
| Demo listings created | [fill in] |
| Coordinator assignment and allocated quantity | [fill in] |
| Wrong pickup PIN response and successful `in_transit` transition | [fill in] |
| Coordinator shipment update and recipient delivery confirmation | [fill in] |
| Wrong delivery PIN response and successful `delivered` transition | [fill in] |
| Audit-chain verification before and after handoff | [fill in] |
| Delivered kilograms reflected on dashboard | [fill in] |
| Environment/browser used | [fill in] |

For a more rigorous evaluation, create synthetic datasets at increasing sizes, run matching and dashboard queries repeatedly, report median timings, and compare indexed query plans with indexes temporarily removed. Clearly report hardware, row counts, and measurement method. Do not present invented timings as results.

## 7. Limitations and ethics

The prototype has role-scoped sessions but no self-service account management, email-based PIN delivery, rate limiting, PIN retry lockout, dietary/allergen schema, refrigeration checks, route planning, or general-purpose allocation cancellation. Coordinator expiry cancels outstanding allocations. Demo accounts share a sample password. Capacity is a declared partner limit with active allocations reserved and released after delivery or cancellation; it is not warehouse inventory. Flask's debug server and default PIN secret are for local demonstration only. Real deployment requires identity, secure PIN delivery, rate limiting, secret management, HTTPS, backups, and food-safety procedures.

## 8. Future enhancements

- Allocation cancellation with capacity release and expiry rules.
- Secure email/SMS delivery for verification codes, plus PIN rate limits and retry lockout.
- Dietary/allergen and food handling fields with safety validation.
- Geospatial distance ranking, volunteer pickup assignment, and notifications.
- PostgreSQL deployment, audit trail, automated integration tests, and anonymized impact analytics.

## 9. Conclusion

FoodLoop demonstrates how database design can support a socially relevant coordination problem. Its normalized relational model, role-scoped access, explicit constraints, indexed queries, trigger-based state validation, chained audit events, and atomic partial-allocation workflow provide a sound academic foundation. The prototype is intentionally scoped for local academic use; real deployment requires stronger account operations, secure code delivery, logistics, cancellation handling, and food-safety controls described above.

## References

1. SQLite Documentation, “CREATE TABLE” and “Transactions”: <https://www.sqlite.org/lang_createtable.html> and <https://www.sqlite.org/lang_transaction.html>.
2. Flask Documentation, “Quickstart”: <https://flask.palletsprojects.com/en/stable/quickstart/>.
3. United Nations Sustainable Development Goal 12, “Responsible Consumption and Production”: <https://sdgs.un.org/goals/goal12>.

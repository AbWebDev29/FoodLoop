# FoodLoop — Community Food Rescue

A database-backed web application for coordinating surplus-food donations between local food businesses and community kitchens, shelters, and food banks. Built as a third-year B.Tech CSE Database Applications project.

## What it does

- Lists surplus food with category, quantity, pickup window, notes, and expiry date.
- Lets donors post food listings; administrators decide which active recipient receives each quantity. A listing can be split across recipients.
- Checks recipient capacity and unassigned food quantity inside an SQLite write transaction.
- Lets coordinators expire unsafe or expired listings, inspect all shipment states, and view both PINs for every allocation.
- Uses pickup PIN verification for `claimed → in_transit`, an administrator shipping confirmation for `in_transit → shipped`, and recipient delivery PIN confirmation for `shipped → delivered`.
- Chains every audit event with SHA-256 and exposes a ledger integrity check.
- Provides donor, recipient, and coordinator accounts with role-scoped pages and APIs.
- Performs assignment, capacity reservation, expiry, and verification transitions inside SQLite write transactions.
- Enforces foreign keys, status domains, positive quantities, and indexes for common query paths.

## Start locally

Requires Python 3.10+.

```bash
cd dbs_da2
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r requirements.txt
# For a fresh database, set long random secrets before seeding and keep them stable.
# export FOODLOOP_PIN_SECRET="replace-with-a-long-random-secret"
# export FOODLOOP_SESSION_SECRET="replace-with-another-long-random-secret"
python seed.py
python app.py
```

Open <http://127.0.0.1:5000>. Run `python seed.py` after updating the project so it migrates an existing database before the app starts; existing listings and accounts are preserved. Active allocations from an older PIN-only schema receive rotated codes, which are printed once in the terminal. Save and share the new codes with the authorized parties. For a fresh database, the seed initializes sample organizations/listings and demo accounts. To reset demo data, stop the app, remove `food_rescue.db`, then run `python seed.py` again. Do not use Flask's development server as a public production deployment.

## Project structure

```text
app.py                 Flask routes and transaction-safe workflows
schema.sql             relational DDL, constraints, and indexes
seed.py                reproducible Bengaluru demo dataset
food_rescue.db         created locally by seed.py (not committed)
templates/login.html   role-aware sign-in page
templates/donor.html   donor dashboard
templates/recipient.html recipient dashboard
templates/admin.html   coordinator dashboard
static/style.css       visual design and responsive layout
static/*.js             login and role-specific dashboard interactions
REPORT.md              submission-ready project report
```

## API overview

| Method | Route | Purpose |
|---|---|---|
| POST | `/api/login` · `/api/logout` | Create or end a signed-in session |
| GET | `/api/donor/dashboard` | Donor's own listings, totals, and allocation status |
| POST | `/api/donations` | Donor creates listings for coordinator review |
| POST | `/api/admin/donations/<id>/assign` | Coordinator assigns a quantity to a recipient and issues PINs |
| POST | `/api/admin/donations/<id>/expire` | Coordinator expires a listing and cancels its open allocations |
| POST | `/api/admin/matches/<id>/shipped` | Coordinator records dispatch after pickup verification |
| GET | `/api/recipient/allocations` | Recipient's incoming and active allocations |
| POST | `/api/matches/<id>/pickup` · `/delivery` | Coordinator verifies pickup; recipient confirms delivery |
| GET | `/api/admin/dashboard` | Coordinator metrics, all listings/allocations, PINs, and full audit log |
| GET | `/api/audit/verify` | Coordinator verifies the SHA-256 audit chain |

The write endpoints return `400` for invalid input, `401` when signed out, `403` for a forbidden action or incorrect PIN, and `409` for an invalid state transition. Passwords use salted PBKDF2-HMAC-SHA256. The coordinator assigns food and receives both PINs. PINs are stored as HMAC digests for verification and Fernet-encrypted values so the coordinator can retrieve current codes; recipients can view only their delivery PIN. Configure stable, private `FOODLOOP_PIN_SECRET` and `FOODLOOP_SESSION_SECRET` values before initializing the database, and keep them stable across restarts. Changing the PIN secret makes encrypted PINs unreadable and verification fail. Development fallback secrets are for local demonstration only.

### Demo sign-ins

The seed script creates six demo accounts. All use password `FoodLoop!26`:

| Role | Email |
|---|---|
| Donor | `donor@foodloop.demo` |
| Donor | `cafe@foodloop.demo` |
| Recipient | `kitchen@foodloop.demo` |
| Recipient | `shelter@foodloop.demo` |
| Recipient | `foodbank@foodloop.demo` |
| Coordinator | `admin@foodloop.demo` |

These are demonstration credentials. Change them before any deployment.

### Proof-of-delivery ledger

Administrators assign an available quantity to an active recipient, after the API verifies listing quantity and recipient capacity. Each allocation follows `claimed → in_transit → shipped → delivered`. The coordinator verifies the pickup PIN, records shipment dispatch, and the recipient confirms arrival with the delivery PIN. Admin expiry cancels outstanding allocations and releases reserved capacity. SQL triggers reject invalid state transitions and append audit events. SQLite has no built-in SHA-256 function, so each application connection registers a small `sha256()` SQL function that the audit trigger calls to compute `SHA256(previous_hash || donation_id || timestamp)`. Append-only triggers guard against updates and deletes, while `/api/audit/verify` recomputes the chain. This is tamper-evident for the prototype; an administrator able to replace both the database and application can still rewrite it.

## Database design

See `schema.sql`. `users` links a role to an organization; `donations` references a donor; `matches` stores split, quantity-bearing assignments and handoff state. Assigned, in-transit, and shipped allocations reserve partner capacity. Donors see their own listings and shipment status; recipients see only their allocations and delivery PINs; coordinators see all listings, allocation statuses, both PINs, system metrics, and the full audit trail. Coordinator expiry actions require a reason and are written to the hash chain.

## Scope and next steps

This is a complete academic prototype, not a production food-safety or logistics system. Self-service account management, secure out-of-band PIN delivery, real transport dispatch, general allocation cancellation, login/PIN rate limits, and deployment hardening are future work. Pending capacity reservations are released after verified delivery. Demo organizations and listings are fictional. The report includes the coordinator-led workflow; replace the results section with measured observations from your own demo before submission.

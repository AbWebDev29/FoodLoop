"""Initialize or migrate the local SQLite database and insert demo data once."""
import hashlib
import hmac
import base64
import os
import secrets
import sqlite3
from cryptography.fernet import Fernet
from pathlib import Path

ROOT = Path(__file__).resolve().parent
path = ROOT / "food_rescue.db"
pin_secret = os.environ.get("FOODLOOP_PIN_SECRET", "local-demo-key-change-before-deployment").encode()
pin_cipher = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"foodloop-pin-encryption:" + pin_secret).digest()))
conn = sqlite3.connect(path)
conn.execute("PRAGMA foreign_keys = ON")
conn.create_function("sha256", 1, lambda value: hashlib.sha256(str(value).encode("utf-8")).hexdigest())
conn.create_function("actor_id", 0, lambda: None)

tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
rebuild_matches = False
if "matches" in tables:
    match_columns = {r[1] for r in conn.execute("PRAGMA table_info(matches)")}
    match_sql = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='matches'").fetchone()[0]
    rebuild_matches = "pickup_pin_hash" not in match_columns or "'offered'" not in match_sql or "'shipped'" not in match_sql
    if rebuild_matches:
        for (trigger,) in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='matches'").fetchall():
            conn.execute(f'DROP TRIGGER "{trigger}"')
        conn.execute("DROP TRIGGER IF EXISTS allocation_audit")
        conn.execute("ALTER TABLE matches RENAME TO matches_legacy")
    else:
        for column in ("pickup_pin_cipher", "delivery_pin_cipher", "shipped_at"):
            if column not in match_columns:
                default = " NOT NULL DEFAULT ''" if column.endswith("_cipher") else ""
                conn.execute(f"ALTER TABLE matches ADD COLUMN {column} TEXT{default}")

# Hash historical events before installing the immutable-ledger triggers.
if "audit_events" in tables:
    audit_columns = {r[1] for r in conn.execute("PRAGMA table_info(audit_events)")}
    if "prev_hash" not in audit_columns:
        conn.execute("ALTER TABLE audit_events ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
    if "event_hash" not in audit_columns:
        conn.execute("ALTER TABLE audit_events ADD COLUMN event_hash TEXT NOT NULL DEFAULT ''")
    if "actor_user_id" not in audit_columns:
        conn.execute("ALTER TABLE audit_events ADD COLUMN actor_user_id INTEGER")
    previous = "0" * 64
    for event_id, donation_id, occurred_at, prev_hash, event_hash in conn.execute(
        "SELECT id,donation_id,occurred_at,prev_hash,event_hash FROM audit_events ORDER BY id"
    ).fetchall():
        donation = "" if donation_id is None else str(donation_id)
        digest = hashlib.sha256(f"{previous}{donation}{occurred_at}".encode()).hexdigest()
        if not prev_hash or not event_hash:
            conn.execute("UPDATE audit_events SET prev_hash=?,event_hash=? WHERE id=?", (previous, digest, event_id))
        previous = event_hash or digest

schema = (ROOT / "schema.sql").read_text()
for trigger in ("donation_created_audit", "donation_status_audit", "allocation_audit",
                "match_state_machine", "match_state_audit", "match_pin_audit",
                "audit_hash_chain", "audit_immutable_update", "audit_immutable_delete"):
    conn.execute(f'DROP TRIGGER IF EXISTS "{trigger}"')
conn.executescript(schema)

if rebuild_matches:
    # Keep historical allocations and issue one-time PINs for any still-pending rows.
    conn.execute("DROP TRIGGER IF EXISTS allocation_audit")
    old_columns = {r[1] for r in conn.execute("PRAGMA table_info(matches_legacy)")}
    old_rows = conn.execute("SELECT * FROM matches_legacy ORDER BY id").fetchall()
    old_names = [r[1] for r in conn.execute("PRAGMA table_info(matches_legacy)")]
    recovery = []
    for row in old_rows:
        old = dict(zip(old_names, row))
        match_id = old["id"]
        pickup = f"{secrets.randbelow(10000):04d}"
        delivery = f"{secrets.randbelow(10000):04d}"
        while delivery == pickup:
            delivery = f"{secrets.randbelow(10000):04d}"
        pickup_hash = hmac.new(pin_secret, f"{match_id}:pickup:{pickup}".encode(), hashlib.sha256).hexdigest()
        delivery_hash = hmac.new(pin_secret, f"{match_id}:delivery:{delivery}".encode(), hashlib.sha256).hexdigest()
        status = old.get("status", "claimed")
        if status == "offered":
            status = "claimed"
        if status in ("claimed", "in_transit", "shipped"):
            recovery.append((match_id, pickup, delivery))
        conn.execute("""INSERT INTO matches(id,donation_id,recipient_id,quantity_kg,status,method,score,
          matched_at,delivered_at,pickup_pin_hash,delivery_pin_hash,pickup_pin_cipher,delivery_pin_cipher)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            match_id, old["donation_id"], old["recipient_id"], old["quantity_kg"], status,
            old.get("method", "legacy-migration"), old.get("score", 0), old.get("matched_at"),
            old.get("delivered_at"), pickup_hash, delivery_hash,
            pin_cipher.encrypt(pickup.encode()).decode(),pin_cipher.encrypt(delivery.encode()).decode()))
    conn.execute("DROP TABLE matches_legacy")
    conn.executescript(schema)  # Recreate indexes whose old names belonged to the renamed table.
    if recovery:
        print("One-time verification PINs for migrated pending allocations (share only with the assigned parties):")
        for match_id, pickup, delivery in recovery:
            print(f"Allocation {match_id}: pickup {pickup}; delivery {delivery}")

# Older databases may have the expanded state constraint but not encrypted PIN columns.
columns = {r[1] for r in conn.execute("PRAGMA table_info(matches)")}
for column in ("pickup_pin_cipher", "delivery_pin_cipher", "shipped_at"):
    if column not in columns:
        default = " NOT NULL DEFAULT ''" if column.endswith("_cipher") else ""
        conn.execute(f"ALTER TABLE matches ADD COLUMN {column} TEXT{default}")
# Existing hash-only codes cannot be recovered; rotate codes once so coordinators can view them.
for match_id,status,pickup_cipher,delivery_cipher in conn.execute(
    "SELECT id,status,pickup_pin_cipher,delivery_pin_cipher FROM matches WHERE status IN ('claimed','in_transit','shipped')"
).fetchall():
    if pickup_cipher and delivery_cipher:
        continue
    pickup = f"{secrets.randbelow(10000):04d}"
    delivery = f"{secrets.randbelow(10000):04d}"
    while delivery == pickup:
        delivery = f"{secrets.randbelow(10000):04d}"
    pickup_hash = hmac.new(pin_secret, f"{match_id}:pickup:{pickup}".encode(), hashlib.sha256).hexdigest()
    delivery_hash = hmac.new(pin_secret, f"{match_id}:delivery:{delivery}".encode(), hashlib.sha256).hexdigest()
    conn.execute("""UPDATE matches SET pickup_pin_hash=?,delivery_pin_hash=?,pickup_pin_cipher=?,delivery_pin_cipher=?
      WHERE id=?""", (pickup_hash,delivery_hash,pin_cipher.encrypt(pickup.encode()).decode(),
      pin_cipher.encrypt(delivery.encode()).decode(),match_id))
    print(f"Rotated PINs for pending allocation {match_id}: pickup {pickup}; delivery {delivery}")

if conn.execute("SELECT COUNT(*) FROM organizations").fetchone()[0] == 0:
    organizations = [
        ("Green Basket Market", "donor", "Indiranagar", 0, "market@example.org"),
        ("Annapurna Community Kitchen", "community kitchen", "Indiranagar", 120, "kitchen@example.org"),
        ("Hope Shelter", "shelter", "Koramangala", 80, "shelter@example.org"),
        ("Bengaluru Food Bank", "food bank", "Jayanagar", 250, "foodbank@example.org"),
        ("Daily Harvest Cafe", "donor", "Jayanagar", 0, "cafe@example.org"),
    ]
    conn.executemany("INSERT INTO organizations(name,kind,area,capacity_kg,contact) VALUES(?,?,?,?,?)", organizations)
    conn.executemany("""INSERT INTO donations(donor_id,title,category,quantity_kg,expiry_date,pickup_window,notes,status)
      VALUES(?,?,?,?,?,?,?,'available')""", [
        (1,"Fresh vegetables & greens","Produce",18,"2026-10-10","Today, 4–7 PM","Washed and packed"),
        (1,"Bread loaves","Bakery",9,"2026-10-09","Today, 5–8 PM","Packed this morning"),
        (5,"Prepared meal boxes","Prepared meals",24,"2026-10-09","Today, 6–8 PM","Vegetarian; keep warm"),
        (5,"Seasonal fruit","Produce",13,"2026-10-11","Tomorrow, 9–11 AM","Apples, bananas, oranges"),
    ])
if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
    def password_digest(password):
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
        return f"{salt.hex()}${digest.hex()}"

    demo_users = [
        ("donor@foodloop.demo", password_digest("FoodLoop!26"), "donor", 1),
        ("cafe@foodloop.demo", password_digest("FoodLoop!26"), "donor", 5),
        ("kitchen@foodloop.demo", password_digest("FoodLoop!26"), "recipient", 2),
        ("shelter@foodloop.demo", password_digest("FoodLoop!26"), "recipient", 3),
        ("foodbank@foodloop.demo", password_digest("FoodLoop!26"), "recipient", 4),
        ("admin@foodloop.demo", password_digest("FoodLoop!26"), "admin", None),
    ]
    conn.executemany("INSERT INTO users(email,password_hash,role,organization_id) VALUES(?,?,?,?)", demo_users)
conn.commit()
conn.close()
print(f"Database ready: {path}")

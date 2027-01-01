PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS organizations (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('donor','community kitchen','shelter','food bank')),
  area TEXT NOT NULL, capacity_kg REAL NOT NULL DEFAULT 0 CHECK(capacity_kg >= 0), contact TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('donor','recipient','admin')),
  organization_id INTEGER REFERENCES organizations(id),
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK((role='admin' AND organization_id IS NULL) OR (role!='admin' AND organization_id IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS donations (
  id INTEGER PRIMARY KEY, donor_id INTEGER NOT NULL REFERENCES organizations(id),
  recipient_id INTEGER REFERENCES organizations(id), title TEXT NOT NULL, category TEXT NOT NULL,
  quantity_kg REAL NOT NULL CHECK(quantity_kg > 0), expiry_date TEXT NOT NULL,
  pickup_window TEXT NOT NULL DEFAULT 'Flexible', notes TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK(status IN ('available','claimed','delivered','expired','cancelled')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, claimed_at TEXT, delivered_at TEXT
);
CREATE TABLE IF NOT EXISTS matches (
  id INTEGER PRIMARY KEY, donation_id INTEGER NOT NULL REFERENCES donations(id),
  recipient_id INTEGER NOT NULL REFERENCES organizations(id), quantity_kg REAL NOT NULL CHECK(quantity_kg > 0),
  status TEXT NOT NULL DEFAULT 'offered' CHECK(status IN ('offered','claimed','in_transit','shipped','delivered','rejected','cancelled')),
  method TEXT NOT NULL, score REAL NOT NULL DEFAULT 0, matched_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  delivered_at TEXT, pickup_pin_hash TEXT NOT NULL DEFAULT '', delivery_pin_hash TEXT NOT NULL DEFAULT '',
  pickup_pin_cipher TEXT NOT NULL DEFAULT '', delivery_pin_cipher TEXT NOT NULL DEFAULT '',
  pickup_verified_at TEXT, in_transit_at TEXT, shipped_at TEXT, delivery_verified_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY, donation_id INTEGER REFERENCES donations(id), event_type TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '', occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  prev_hash TEXT NOT NULL DEFAULT '', event_hash TEXT NOT NULL DEFAULT '', actor_user_id INTEGER
);
CREATE TRIGGER IF NOT EXISTS donation_created_audit AFTER INSERT ON donations
BEGIN INSERT INTO audit_events(donation_id,event_type,details,actor_user_id) VALUES(NEW.id,'listed',NEW.title,actor_id()); END;
CREATE TRIGGER IF NOT EXISTS donation_status_audit AFTER UPDATE OF status ON donations
WHEN OLD.status != NEW.status
BEGIN INSERT INTO audit_events(donation_id,event_type,details,actor_user_id) VALUES(NEW.id,'status_changed',OLD.status || ' → ' || NEW.status,actor_id()); END;
CREATE TRIGGER IF NOT EXISTS allocation_audit AFTER INSERT ON matches
BEGIN INSERT INTO audit_events(donation_id,event_type,details,actor_user_id) VALUES(NEW.donation_id,'allocated',NEW.quantity_kg || ' kg to partner #' || NEW.recipient_id,actor_id()); END;
CREATE TRIGGER IF NOT EXISTS match_state_machine BEFORE UPDATE OF status ON matches
WHEN NOT ((OLD.status='offered' AND NEW.status IN ('claimed','rejected')) OR
          (OLD.status='claimed' AND NEW.status='in_transit') OR
          (OLD.status='in_transit' AND NEW.status='shipped') OR
          (OLD.status='shipped' AND NEW.status='delivered') OR
          (OLD.status IN ('offered','claimed','in_transit','shipped') AND NEW.status='cancelled'))
BEGIN SELECT RAISE(ABORT,'invalid allocation state transition'); END;
CREATE TRIGGER IF NOT EXISTS match_state_audit AFTER UPDATE OF status ON matches
WHEN OLD.status != NEW.status
BEGIN INSERT INTO audit_events(donation_id,event_type,details,actor_user_id)
  VALUES(NEW.donation_id,'allocation_' || NEW.status,'allocation #' || NEW.id || ': ' || OLD.status || ' → ' || NEW.status,actor_id()); END;
CREATE TRIGGER IF NOT EXISTS match_pin_audit AFTER UPDATE OF pickup_pin_hash,delivery_pin_hash,pickup_pin_cipher,delivery_pin_cipher ON matches
WHEN OLD.pickup_pin_hash != NEW.pickup_pin_hash OR OLD.delivery_pin_hash != NEW.delivery_pin_hash
  OR OLD.pickup_pin_cipher != NEW.pickup_pin_cipher OR OLD.delivery_pin_cipher != NEW.delivery_pin_cipher
BEGIN INSERT INTO audit_events(donation_id,event_type,details,actor_user_id)
  VALUES(NEW.donation_id,'pin_rotated','verification PIN rotated for allocation #' || NEW.id,actor_id()); END;
CREATE TRIGGER IF NOT EXISTS audit_hash_chain AFTER INSERT ON audit_events
BEGIN
  UPDATE audit_events SET
    prev_hash=COALESCE((SELECT event_hash FROM audit_events WHERE id<NEW.id ORDER BY id DESC LIMIT 1),
      '0000000000000000000000000000000000000000000000000000000000000000'),
    event_hash=sha256(
      COALESCE((SELECT event_hash FROM audit_events WHERE id<NEW.id ORDER BY id DESC LIMIT 1),
        '0000000000000000000000000000000000000000000000000000000000000000') ||
      COALESCE(CAST(NEW.donation_id AS TEXT),'') || NEW.occurred_at
    ) WHERE id=NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS audit_immutable_update BEFORE UPDATE ON audit_events
WHEN OLD.event_hash != ''
BEGIN SELECT RAISE(ABORT,'audit ledger is immutable'); END;
CREATE TRIGGER IF NOT EXISTS audit_immutable_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT,'audit ledger is immutable'); END;
CREATE INDEX IF NOT EXISTS idx_donations_status_expiry ON donations(status, expiry_date);
CREATE INDEX IF NOT EXISTS idx_donations_donor ON donations(donor_id);
CREATE INDEX IF NOT EXISTS idx_org_kind_area_capacity ON organizations(kind, area, capacity_kg);
CREATE INDEX IF NOT EXISTS idx_match_partner_status ON matches(recipient_id, status);
CREATE INDEX IF NOT EXISTS idx_match_donation_status ON matches(donation_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_donation_time ON audit_events(donation_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_users_email_role ON users(email, role, active);

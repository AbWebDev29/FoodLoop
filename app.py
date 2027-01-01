"""Community Food Rescue: a small, database-first Flask application."""
from datetime import date
import hashlib
import hmac
import base64
import math
from functools import wraps
import os
from pathlib import Path
import re
import secrets
import sqlite3
from cryptography.fernet import Fernet, InvalidToken

from flask import Flask, jsonify, render_template, request, session, redirect, url_for, has_request_context

ROOT = Path(__file__).resolve().parent
app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["SECRET_KEY"] = os.environ.get("FOODLOOP_SESSION_SECRET", "local-demo-session-key-change-before-deployment")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
PIN_SECRET = os.environ.get("FOODLOOP_PIN_SECRET", "local-demo-key-change-before-deployment").encode()
PIN_CIPHER = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"foodloop-pin-encryption:" + PIN_SECRET).digest()))
ZERO_HASH = "0" * 64


def db():
    conn = sqlite3.connect(ROOT / "food_rescue.db", timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.create_function("sha256", 1, lambda value: hashlib.sha256(str(value).encode("utf-8")).hexdigest())
    conn.create_function("actor_id", 0, lambda: session.get("user_id") if has_request_context() else None)
    return conn


def pin_hash(match_id, role, pin):
    message = f"{match_id}:{role}:{pin}".encode()
    return hmac.new(PIN_SECRET, message, hashlib.sha256).hexdigest()


def encrypt_pin(pin):
    return PIN_CIPHER.encrypt(pin.encode("ascii")).decode("ascii")


def decrypt_pin(ciphertext):
    try:
        return PIN_CIPHER.decrypt(ciphertext.encode("ascii")).decode("ascii") if ciphertext else ""
    except (InvalidToken, ValueError):
        return ""


def current_user():
    user_id=session.get("user_id")
    if not user_id: return None
    with db() as c:
        row=c.execute("""SELECT u.id,u.email,u.role,u.organization_id,u.active,o.name organization_name
          FROM users u LEFT JOIN organizations o ON o.id=u.organization_id WHERE u.id=?""",(user_id,)).fetchone()
    return dict(row) if row and row['active'] else None


def roles_required(*roles):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args,**kwargs):
            user=current_user()
            if not user: return jsonify(error="Please log in."),401
            if user['role'] not in roles: return jsonify(error="Your account cannot access this operation."),403
            request.user=user
            return fn(*args,**kwargs)
        return wrapped
    return decorate


def password_matches(stored,password):
    try:
        salt_hex,digest_hex=stored.split("$",1)
        actual=hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt_hex),310_000).hex()
        return hmac.compare_digest(digest_hex,actual)
    except (ValueError,TypeError):
        return False


@app.get("/")
def home():
    if current_user(): return redirect(url_for("dashboard_page"))
    return render_template("login.html")


@app.get("/dashboard")
def dashboard_page():
    user=current_user()
    if not user: return redirect(url_for("home"))
    return render_template({"donor":"donor.html","recipient":"recipient.html","admin":"admin.html"}[user['role']],user=user)


@app.post("/api/login")
def login():
    data=request.get_json(silent=True) or {}
    email=str(data.get("email","")).strip()
    password=str(data.get("password",""))
    with db() as c:
        row=c.execute("SELECT id,email,password_hash,role,active FROM users WHERE email=? COLLATE NOCASE",(email,)).fetchone()
    if not row or not row['active'] or not password_matches(row['password_hash'],password):
        return jsonify(error="Email or password is incorrect."),401
    session.clear(); session['user_id']=row['id']
    return jsonify(role=row['role'],next=url_for("dashboard_page"))


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(message="Logged out.",next=url_for("home"))


@app.get("/api/session")
def session_info():
    user=current_user()
    if not user: return jsonify(authenticated=False)
    user.pop('active',None)
    return jsonify(authenticated=True,user=user)


@app.get("/api/dashboard")
@roles_required("admin")
def dashboard():
    with db() as c:
        stats = c.execute("""SELECT
          (SELECT COUNT(*) FROM donations WHERE status IN ('available','claimed')) available,
          (SELECT COUNT(DISTINCT donation_id) FROM matches WHERE status IN ('claimed','in_transit','shipped')) claimed,
          (SELECT COALESCE(SUM(quantity_kg),0) FROM matches WHERE status='delivered') rescued_kg,
          (SELECT COUNT(*) FROM organizations WHERE active=1) partners""").fetchone()
        rows = c.execute("""SELECT d.*, o.name donor_name, o.area donor_area,
          d.quantity_kg-COALESCE(SUM(CASE WHEN m.status NOT IN ('rejected','cancelled') THEN m.quantity_kg ELSE 0 END),0) remaining_kg,
          COALESCE(SUM(CASE WHEN m.status NOT IN ('rejected','cancelled') THEN m.quantity_kg ELSE 0 END),0) allocated_kg,
          GROUP_CONCAT(r.name, ', ') recipient_names
          FROM donations d JOIN organizations o ON o.id=d.donor_id
          LEFT JOIN matches m ON m.donation_id=d.id
          LEFT JOIN organizations r ON r.id=m.recipient_id
          GROUP BY d.id ORDER BY d.expiry_date, d.created_at DESC""").fetchall()
        categories = c.execute("SELECT category, SUM(quantity_kg) kg FROM donations GROUP BY category ORDER BY kg DESC").fetchall()
    return jsonify(stats=dict(stats), donations=[dict(x) for x in rows], categories=[dict(x) for x in categories])


@app.get("/api/donor/dashboard")
@roles_required("donor")
def donor_dashboard():
    org_id=request.user['organization_id']
    with db() as c:
        stats=c.execute("""SELECT
          (SELECT COUNT(*) FROM donations WHERE donor_id=? AND status IN ('available','claimed') AND expiry_date>=?) active,
          (SELECT COUNT(*) FROM matches m JOIN donations d ON d.id=m.donation_id
            WHERE d.donor_id=? AND m.status IN ('offered','claimed','in_transit','shipped')) allocations,
          (SELECT COALESCE(SUM(m.quantity_kg),0) FROM matches m JOIN donations d ON d.id=m.donation_id
            WHERE d.donor_id=? AND m.status='delivered') rescued_kg,
          (SELECT COUNT(*) FROM donations WHERE donor_id=? AND status='expired') spoiled""",(org_id,date.today().isoformat(),org_id,org_id,org_id)).fetchone()
        rows=c.execute("""SELECT d.*,o.name donor_name,
          d.quantity_kg-COALESCE(SUM(CASE WHEN m.status NOT IN ('rejected','cancelled') THEN m.quantity_kg ELSE 0 END),0) remaining_kg,
          COALESCE(SUM(CASE WHEN m.status NOT IN ('rejected','cancelled') THEN m.quantity_kg ELSE 0 END),0) allocated_kg,
          GROUP_CONCAT(CASE WHEN m.status NOT IN ('rejected','cancelled') THEN r.name END, ', ') recipient_names
          FROM donations d JOIN organizations o ON o.id=d.donor_id
          LEFT JOIN matches m ON m.donation_id=d.id LEFT JOIN organizations r ON r.id=m.recipient_id
          WHERE d.donor_id=? GROUP BY d.id
          ORDER BY d.expiry_date,d.created_at DESC""",(org_id,)).fetchall()
        allocations=c.execute("""SELECT m.id match_id,m.quantity_kg,m.status,m.donation_id,d.title,r.name recipient_name
          FROM matches m JOIN donations d ON d.id=m.donation_id JOIN organizations r ON r.id=m.recipient_id
          WHERE d.donor_id=? AND m.status NOT IN ('rejected','cancelled') ORDER BY m.id DESC""",(org_id,)).fetchall()
    return jsonify(user=request.user,stats=dict(stats),donations=[dict(r) for r in rows],allocations=[dict(r) for r in allocations])


@app.get("/api/recipient/allocations")
@roles_required("recipient")
def recipient_allocations():
    with db() as c:
        capacity=c.execute("""SELECT o.capacity_kg-COALESCE((SELECT SUM(quantity_kg) FROM matches
          WHERE recipient_id=o.id AND status IN ('offered','claimed','in_transit','shipped')),0) available_kg
          FROM organizations o WHERE o.id=?""",(request.user['organization_id'],)).fetchone()
        rows=c.execute("""SELECT m.id,m.quantity_kg,m.status,m.matched_at,m.delivery_pin_cipher,d.id donation_id,d.title,
          d.category,d.expiry_date,d.pickup_window,d.notes,donor.name donor_name,donor.area donor_area
          FROM matches m JOIN donations d ON d.id=m.donation_id
          JOIN organizations donor ON donor.id=d.donor_id
          WHERE m.recipient_id=? AND m.status NOT IN ('rejected','cancelled')
          ORDER BY CASE m.status WHEN 'claimed' THEN 0 WHEN 'in_transit' THEN 1 WHEN 'shipped' THEN 2 ELSE 3 END,m.matched_at DESC""",(request.user['organization_id'],)).fetchall()
    allocations=[]
    for row in rows:
        item=dict(row); item['delivery_pin']=decrypt_pin(item.pop('delivery_pin_cipher')); allocations.append(item)
    return jsonify(user=request.user,capacity_available_kg=max(0,capacity['available_kg'] if capacity else 0),allocations=allocations)


@app.get("/api/admin/dashboard")
@roles_required("admin")
def admin_dashboard():
    with db() as c:
        stats=c.execute("""SELECT
          (SELECT COALESCE(SUM(quantity_kg),0) FROM matches WHERE status='delivered') rescued_kg,
          (SELECT COUNT(*) FROM donations WHERE status IN ('available','claimed') AND expiry_date>=?) active_listings,
          (SELECT COUNT(*) FROM donations WHERE status='expired' OR (status IN ('available','claimed') AND expiry_date<?)) spoiled_count,
          (SELECT COALESCE(SUM(quantity_kg),0) FROM donations WHERE status='expired' OR (status IN ('available','claimed') AND expiry_date<?)) spoiled_kg,
          (SELECT COUNT(*) FROM organizations WHERE active=1) partners,
          (SELECT COUNT(*) FROM users WHERE active=1) accounts,
          (SELECT COUNT(*) FROM audit_events) audit_events""",(date.today().isoformat(),date.today().isoformat(),date.today().isoformat())).fetchone()
        donations=c.execute("""SELECT d.id,d.title,d.quantity_kg,d.expiry_date,d.status,o.name donor_name,
          COALESCE(SUM(CASE WHEN m.status NOT IN ('rejected','cancelled') THEN m.quantity_kg ELSE 0 END),0) allocated_kg
          FROM donations d JOIN organizations o ON o.id=d.donor_id LEFT JOIN matches m ON m.donation_id=d.id
          GROUP BY d.id ORDER BY d.created_at DESC""").fetchall()
        allocations=c.execute("""SELECT m.id match_id,m.donation_id,m.quantity_kg,m.status,m.matched_at,
          m.pickup_verified_at,m.in_transit_at,m.shipped_at,m.delivery_verified_at,m.pickup_pin_cipher,m.delivery_pin_cipher,
          d.title,d.expiry_date,donor.name donor_name,recipient.name recipient_name
          FROM matches m JOIN donations d ON d.id=m.donation_id
          JOIN organizations donor ON donor.id=d.donor_id
          JOIN organizations recipient ON recipient.id=m.recipient_id
          ORDER BY m.id DESC""").fetchall()
        events=c.execute("""SELECT a.id,a.donation_id,a.event_type,a.details,a.occurred_at,a.prev_hash,a.event_hash,
          COALESCE(u.email,'system / migrated') actor_email FROM audit_events a
          LEFT JOIN users u ON u.id=a.actor_user_id ORDER BY a.id DESC""").fetchall()
    verification=verify_audit_chain_data()
    allocation_data=[]
    for row in allocations:
        item=dict(row)
        item['pickup_pin']=decrypt_pin(item.pop('pickup_pin_cipher'))
        item['delivery_pin']=decrypt_pin(item.pop('delivery_pin_cipher'))
        allocation_data.append(item)
    return jsonify(stats=dict(stats),donations=[dict(x) for x in donations],allocations=allocation_data,
                   recipients=recipient_choices(),audit_events=[dict(x) for x in events],chain=verification)


def recipient_choices():
    with db() as c:
        rows=c.execute("""SELECT o.id,o.name,o.kind,o.area,o.capacity_kg,
          o.capacity_kg-COALESCE(SUM(CASE WHEN m.status IN ('claimed','in_transit','shipped') THEN m.quantity_kg ELSE 0 END),0) available_kg
          FROM organizations o LEFT JOIN matches m ON m.recipient_id=o.id
          WHERE o.active=1 AND o.kind IN ('community kitchen','shelter','food bank')
          GROUP BY o.id ORDER BY o.name""").fetchall()
    return [dict(row) for row in rows]


@app.post("/api/admin/donations/<int:donation_id>/expire")
@app.post("/api/admin/donations/<int:donation_id>/override")
@roles_required("admin")
def admin_override_listing(donation_id):
    data=request.get_json(silent=True) or {}
    reason=str(data.get('reason','')).strip()
    if not reason: return jsonify(error="Provide a reason for the coordinator override."),400
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        donation=c.execute("SELECT status FROM donations WHERE id=?",(donation_id,)).fetchone()
        if not donation: c.rollback(); return jsonify(error="Listing not found."),404
        if donation['status'] not in ('available','claimed'):
            c.rollback(); return jsonify(error="Only active listings can be overridden."),409
        c.execute("UPDATE matches SET status='cancelled' WHERE donation_id=? AND status IN ('offered','claimed','in_transit','shipped')",(donation_id,))
        c.execute("UPDATE donations SET status='expired' WHERE id=?",(donation_id,))
        c.execute("INSERT INTO audit_events(donation_id,event_type,details,actor_user_id) VALUES(?,'admin_override',?,?)",
                  (donation_id,f"{request.user['email']}: {reason}",request.user['id']))
    return jsonify(message="Listing marked expired by coordinator. Active allocations were cancelled and capacity released.")


@app.post("/api/admin/donations/<int:donation_id>/assign")
@roles_required("admin")
def admin_assign_donation(donation_id):
    data=request.get_json(silent=True) or {}
    try:
        recipient_id=int(data.get('recipient_id'))
        quantity=float(data.get('quantity_kg'))
        if not math.isfinite(quantity) or quantity<=0: raise ValueError
    except (TypeError,ValueError):
        return jsonify(error="Choose a recipient and enter a positive quantity."),400
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        donation=c.execute("""SELECT d.*,d.quantity_kg-COALESCE((SELECT SUM(quantity_kg) FROM matches
          WHERE donation_id=d.id AND status NOT IN ('rejected','cancelled')),0) remaining_kg
          FROM donations d WHERE d.id=?""",(donation_id,)).fetchone()
        recipient=c.execute("""SELECT id,name,capacity_kg FROM organizations
          WHERE id=? AND active=1 AND kind IN ('community kitchen','shelter','food bank')""",(recipient_id,)).fetchone()
        if not donation or donation['status'] not in ('available','claimed'):
            c.rollback(); return jsonify(error="This listing is unavailable for assignment."),409
        if donation['expiry_date']<date.today().isoformat():
            c.rollback(); return jsonify(error="This listing has expired. Mark it expired instead."),409
        if not recipient:
            c.rollback(); return jsonify(error="Choose an active recipient organization."),400
        if quantity>donation['remaining_kg']+0.0001:
            c.rollback(); return jsonify(error=f"Only {donation['remaining_kg']:.1f} kg remains unassigned."),409
        capacity=c.execute("""SELECT ?-COALESCE(SUM(quantity_kg),0) available_kg FROM matches
        WHERE recipient_id=? AND status IN ('offered','claimed','in_transit','shipped')""",
          (recipient['capacity_kg'],recipient_id)).fetchone()['available_kg']
        if quantity>capacity+0.0001:
            c.rollback(); return jsonify(error=f"Recipient has only {max(0,capacity):.1f} kg capacity available."),409
        cur=c.execute("""INSERT INTO matches(donation_id,recipient_id,quantity_kg,status,method,score)
          VALUES(?,?,?,'claimed','coordinator-assigned',0)""",(donation_id,recipient_id,quantity))
        match_id=cur.lastrowid
        pickup=f"{secrets.randbelow(10000):04d}"
        delivery=f"{secrets.randbelow(10000):04d}"
        while delivery==pickup: delivery=f"{secrets.randbelow(10000):04d}"
        c.execute("""UPDATE matches SET pickup_pin_hash=?,delivery_pin_hash=?,pickup_pin_cipher=?,delivery_pin_cipher=?
          WHERE id=?""",(pin_hash(match_id,'pickup',pickup),pin_hash(match_id,'delivery',delivery),
          encrypt_pin(pickup),encrypt_pin(delivery),match_id))
        remaining=donation['remaining_kg']-quantity
        if remaining<=0.0001:
            c.execute("UPDATE donations SET status='claimed',claimed_at=COALESCE(claimed_at,CURRENT_TIMESTAMP) WHERE id=?",(donation_id,))
    return jsonify(message=f"Assigned {quantity:.1f} kg to {recipient['name']}.",match_id=match_id,
                   pickup_pin=pickup,delivery_pin=delivery,remaining_kg=max(0,remaining)),201


@app.post("/api/admin/matches/<int:match_id>/shipped")
@roles_required("admin")
def admin_mark_shipped(match_id):
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        row=c.execute("SELECT status FROM matches WHERE id=?",(match_id,)).fetchone()
        if not row:
            c.rollback(); return jsonify(error="Allocation not found."),404
        if row['status']!='in_transit':
            c.rollback(); return jsonify(error="Only an in-transit allocation can be marked shipped."),409
        c.execute("UPDATE matches SET status='shipped',shipped_at=CURRENT_TIMESTAMP WHERE id=?",(match_id,))
    return jsonify(message="Shipment marked as shipped.")


@app.get("/api/organizations")
@roles_required("donor","recipient","admin")
def organizations():
    with db() as c:
        return jsonify([dict(x) for x in c.execute("SELECT id,name,kind,area,capacity_kg FROM organizations WHERE active=1 ORDER BY name")])


@app.post("/api/donations")
@roles_required("donor")
def create_donation():
    data = request.get_json(force=True)
    required = ("title", "category", "quantity_kg", "expiry_date")
    if any(not data.get(k) for k in required):
        return jsonify(error="Please complete all required fields."), 400
    try:
        kg = float(data["quantity_kg"])
        exp = date.fromisoformat(data["expiry_date"])
        if kg <= 0 or exp < date.today():
            raise ValueError
        with db() as c:
            donor_id=request.user['organization_id']
            organization=c.execute("SELECT kind,active FROM organizations WHERE id=?",(donor_id,)).fetchone()
            if not organization or organization['kind']!='donor' or not organization['active']:
                return jsonify(error="This donor account is not linked to an active donor organization."),403
            cur = c.execute("""INSERT INTO donations(donor_id,title,category,quantity_kg,expiry_date,
              pickup_window,notes,status) VALUES(?,?,?,?,?,?,?,'available')""",
              (donor_id, data["title"].strip(), data["category"], kg, exp.isoformat(),
               data.get("pickup_window", "Flexible"), data.get("notes", "").strip()))
            return jsonify(id=cur.lastrowid, message="Donation listed successfully."), 201
    except (ValueError, TypeError, sqlite3.IntegrityError):
        return jsonify(error="Check the quantity, expiry date, and donor."), 400


def verify_pin_transition(match_id, role, source_status, target_status, timestamp_column):
    payload=request.get_json(silent=True) or {}
    pin=str(payload.get('pin',''))
    if not re.fullmatch(r"\d{4}",pin):
        return jsonify(error="Enter the four-digit verification PIN."),400
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        allocation=c.execute("""SELECT m.*,d.donor_id FROM matches m JOIN donations d ON d.id=m.donation_id
          WHERE m.id=?""",(match_id,)).fetchone()
        if not allocation:
            c.rollback()
            return jsonify(error="Allocation not found."),404
        if allocation['status'] != source_status:
            c.rollback()
            return jsonify(error=f"This allocation must be {source_status} before this verification step."),409
        if role=='pickup' and request.user['role']!='admin':
            c.rollback(); return jsonify(error="Only the coordinator can verify the pickup PIN."),403
        if role=='delivery' and (request.user['role']!='recipient' or allocation['recipient_id']!=request.user['organization_id']):
            c.rollback(); return jsonify(error="Only the assigned recipient can verify delivery."),403
        if not hmac.compare_digest(allocation[f"{role}_pin_hash"],pin_hash(match_id,role,pin)):
            c.rollback()
            return jsonify(error="That verification PIN is incorrect."),403
        c.execute(f"UPDATE matches SET status=?,{timestamp_column}=CURRENT_TIMESTAMP WHERE id=?",
                  (target_status,match_id))
        if target_status=='delivered':
            donation_id=allocation['donation_id']
            donation=c.execute("SELECT quantity_kg FROM donations WHERE id=?",(donation_id,)).fetchone()
            totals=c.execute("""SELECT COALESCE(SUM(quantity_kg),0) allocated,
              SUM(CASE WHEN status!='delivered' THEN 1 ELSE 0 END) pending
              FROM matches WHERE donation_id=?""",(donation_id,)).fetchone()
            if totals['allocated'] >= donation['quantity_kg']-0.0001 and totals['pending']==0:
                c.execute("UPDATE donations SET status='delivered',delivered_at=CURRENT_TIMESTAMP WHERE id=?",(donation_id,))
    return jsonify(message="Pickup verified; allocation is in transit." if target_status=='in_transit'
                   else "Delivery verified. Capacity reservation released.")


@app.post("/api/matches/<int:match_id>/pickup")
@roles_required("admin")
def verify_pickup(match_id):
    return verify_pin_transition(match_id,'pickup','claimed','in_transit','in_transit_at')


@app.post("/api/matches/<int:match_id>/delivery")
@roles_required("recipient")
def verify_delivery(match_id):
    return verify_pin_transition(match_id,'delivery','shipped','delivered','delivery_verified_at')


@app.get("/api/donations/<int:donation_id>/allocations")
@roles_required("donor","recipient","admin")
def donation_allocations(donation_id):
    with db() as c:
        donation=c.execute("SELECT donor_id FROM donations WHERE id=?",(donation_id,)).fetchone()
        if not donation: return jsonify(error="Listing not found."),404
        user=request.user
        if user['role']=='donor' and donation['donor_id']!=user['organization_id']:
            return jsonify(error="This listing belongs to another donor."),403
        if user['role']=='recipient':
            linked=c.execute("SELECT 1 FROM matches WHERE donation_id=? AND recipient_id=?",(donation_id,user['organization_id'])).fetchone()
            if not linked: return jsonify(error="This listing is not assigned to your organization."),403
        rows=c.execute("""SELECT m.id,m.quantity_kg,m.status,m.matched_at,m.pickup_verified_at,
          m.in_transit_at,m.delivery_verified_at,o.name recipient_name
          FROM matches m JOIN organizations o ON o.id=m.recipient_id
          WHERE m.donation_id=? ORDER BY m.id""",(donation_id,)).fetchall()
        return jsonify(allocations=[dict(r) for r in rows])


@app.get("/api/donations/<int:donation_id>/history")
@roles_required("donor","recipient","admin")
def donation_history(donation_id):
    with db() as c:
        donation=c.execute("SELECT donor_id FROM donations WHERE id=?",(donation_id,)).fetchone()
        if not donation: return jsonify(error="Listing not found."),404
        if request.user['role']=='donor' and donation['donor_id']!=request.user['organization_id']:
            return jsonify(error="This listing belongs to another donor."),403
        if request.user['role']=='recipient':
            linked=c.execute("SELECT 1 FROM matches WHERE donation_id=? AND recipient_id=?",(donation_id,request.user['organization_id'])).fetchone()
            if not linked: return jsonify(error="This listing is not assigned to your organization."),403
        rows=c.execute("""SELECT id,event_type,details,occurred_at,prev_hash,event_hash,actor_user_id
          FROM audit_events WHERE donation_id=? ORDER BY id""",(donation_id,)).fetchall()
        return jsonify(events=[dict(x) for x in rows])


@app.get("/api/audit/verify")
@roles_required("admin")
def verify_audit_chain():
    return jsonify(verify_audit_chain_data())


def verify_audit_chain_data():
    with db() as c:
        rows=c.execute("SELECT id,donation_id,occurred_at,prev_hash,event_hash FROM audit_events ORDER BY id").fetchall()
    previous=ZERO_HASH
    for row in rows:
        donation_id='' if row['donation_id'] is None else str(row['donation_id'])
        expected=hashlib.sha256(f"{previous}{donation_id}{row['occurred_at']}".encode('utf-8')).hexdigest()
        if row['prev_hash']!=previous or not hmac.compare_digest(row['event_hash'],expected):
            return dict(valid=False,checked_events=row['id']-1,invalid_event_id=row['id'],head_hash=previous)
        previous=row['event_hash']
    return dict(valid=True,checked_events=len(rows),invalid_event_id=None,head_hash=previous)


if __name__ == "__main__":
    app.run(debug=True, port=5000)

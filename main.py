# main.py — GATEWAY X server (6 users, single owner)
#
# Panel / local run:
#   OWNER_KEY=strong-owner-key python main.py
#
# Optional Telegram alerts (env):
#   TG_BOT_TOKEN=...  TG_CHAT_ID=...
#   DATABASE_URL=sqlite:///./gatewayx.db   (default)
#
# Secret direct-entry panel:
#   <your-server-url>/ownervanshx008   -> opens the owner panel automatically,
#   no need to type the owner key. Change OWNER_SECRET_PATH below if you want
#   a different secret word.

import hashlib
import os
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import (Boolean, Column, DateTime, Float, ForeignKey, Integer,
                        String, Text, UniqueConstraint, create_engine)
from sqlalchemy.orm import Session as DBSession, declarative_base, sessionmaker

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./gatewayx.db")
OWNER_KEY = os.environ.get("OWNER_KEY", "change-me-owner-key")
TG_BOT_TOKEN = os.environ.get("TG_BOT_TOKEN", "")
TG_CHAT_ID = os.environ.get("TG_CHAT_ID", "")
MAX_USERS = 6
OFFLINE_AFTER_SEC = 120   # itni der heartbeat na aaye to offline
ORDER_TTL_MIN = 15        # order kitne minute tak pending rahe

# Secret path jo seedha owner panel khol de, bina key type kiye.
# Chaho to isse apna khud ka secret word bana lo.
OWNER_SECRET_PATH = os.environ.get("OWNER_SECRET_PATH", "ownervanshx008")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False)
Base = declarative_base()


def now():
    # UTC time (naive datetime, database me ek hi format rahe)
    return datetime.now(timezone.utc).replace(tzinfo=None)


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def hash_password(pw: str) -> str:
    salt = secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()


def check_password(pw: str, stored: str) -> bool:
    salt, digest = stored.split("$", 1)
    calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000).hex()
    return secrets.compare_digest(calc, digest)


# ---------------- Models ----------------

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(50), unique=True, nullable=False)
    email = Column(String(120), nullable=False)
    pw_hash = Column(String(255), nullable=False)
    bank_name = Column(String(100), default="")
    status = Column(String(20), default="pending")  # pending | active | blocked
    api_key_hash = Column(String(64), nullable=True)
    api_key_hint = Column(String(12), nullable=True)
    last_seen = Column(DateTime, nullable=True)
    online = Column(Boolean, default=False)
    created_at = Column(DateTime, default=now)


class Session(Base):
    __tablename__ = "sessions"
    id = Column(Integer, primary_key=True)
    token_hash = Column(String(64), unique=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=now)


class Payment(Base):
    __tablename__ = "payments"
    __table_args__ = (UniqueConstraint("user_id", "utr", name="uq_user_utr"),)
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    utr = Column(String(40), nullable=False, index=True)
    amount = Column(Float, nullable=False)
    txn_type = Column(String(10))
    bank = Column(String(100), default="")
    sms_time = Column(String(60), default="")
    raw_sms = Column(Text)
    received_at = Column(DateTime, default=now)
    order_id = Column(Integer, nullable=True)
    verified = Column(Boolean, default=False)
    verified_at = Column(DateTime, nullable=True)


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    amount = Column(Float, nullable=False)
    status = Column(String(20), default="generated")  # generated | pending | confirmed | expired
    created_at = Column(DateTime, default=now)
    expires_at = Column(DateTime)
    payment_utr = Column(String(40), nullable=True)


Base.metadata.create_all(engine)


# ---------------- Helpers ----------------

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def notify(text: str):
    if not (TG_BOT_TOKEN and TG_CHAT_ID):
        return
    try:
        data = urllib.parse.urlencode({"chat_id": TG_CHAT_ID, "text": text}).encode()
        urllib.request.urlopen(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage", data=data, timeout=8
        )
    except Exception:
        pass


# SMS parser: "Rs. 185.00 debited from Airtel Payments Bank a/c Txn ID 206899215004 Bal:1.17 ..."
RE_AMOUNT = re.compile(r"(?:Rs\.?|INR|₹)\s*([\d,]+(?:\.\d{1,2})?)", re.I)
RE_UTR = re.compile(r"(?:Txn\s*ID|UTR|RRN|Ref(?:erence)?\s*(?:No\.?)?)[\s:#-]*([A-Za-z0-9]{6,30})", re.I)
RE_TYPE = re.compile(r"\b(debited|credited)\b", re.I)
RE_TIME = re.compile(
    r"(\d{1,2}[-/][A-Za-z]{3}[-/]\d{2,4}\s+\d{1,2}:\d{2}(?::\d{2})?|"
    r"\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\s+\d{1,2}:\d{2}(?::\d{2})?|"
    r"\d{1,2}:\d{2}(?::\d{2})?\s*(?:AM|PM)?\s*(?:on\s+)?\d{1,2}[-/]\d{1,2}[-/]\d{2,4})",
    re.I,
)


def parse_sms(body: str) -> dict:
    amt = RE_AMOUNT.search(body)
    utr = RE_UTR.search(body)
    typ = RE_TYPE.search(body)
    tm = RE_TIME.search(body)
    if not (amt and utr and typ):
        raise HTTPException(422, "SMS parse nahi hua (amount/UTR/debited-credited nahi mila)")
    return {
        "amount": float(amt.group(1).replace(",", "")),
        "utr": utr.group(1),
        "txn_type": typ.group(1).lower(),
        "sms_time": tm.group(1) if tm else "",
    }


# ---------------- Auth dependencies ----------------

def owner_auth(x_owner_key: str = Header(default="")):
    if not secrets.compare_digest(x_owner_key, OWNER_KEY):
        raise HTTPException(401, "galat owner key")
    return True


def api_key_user(x_api_key: str = Header(default=""), db: DBSession = Depends(get_db)) -> User:
    user = db.query(User).filter(User.api_key_hash == sha(x_api_key)).first() if x_api_key else None
    if not user:
        raise HTTPException(401, "invalid ya revoked API key")
    if user.status != "active":
        raise HTTPException(403, "account active nahi hai")
    return user


def session_user(authorization: str = Header(default=""), db: DBSession = Depends(get_db)) -> User:
    token = authorization.replace("Bearer ", "")
    s = db.query(Session).filter(Session.token_hash == sha(token)).first() if token else None
    if not s:
        raise HTTPException(401, "login karo")
    return db.get(User, s.user_id)


# ---------------- Background: offline monitor ----------------

def offline_monitor():
    while True:
        time.sleep(30)
        try:
            db = SessionLocal()
            cutoff = now() - timedelta(seconds=OFFLINE_AFTER_SEC)
            for u in db.query(User).filter(User.online == True).all():  # noqa: E712
                if u.last_seen and u.last_seen < cutoff:
                    u.online = False
                    notify(f"🔴 {u.username} ka phone OFFLINE hai (net band ya app band). "
                           f"Net aate hi pending SMS apne aap verify honge.")
            db.commit()
            db.close()
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    threading.Thread(target=offline_monitor, daemon=True).start()
    yield


app = FastAPI(title="GATEWAY X", version="1.0.0", lifespan=lifespan)


# ---------------- Request models ----------------

class SignupIn(BaseModel):
    username: str
    email: str
    password: str
    bank_name: str = ""


class LoginIn(BaseModel):
    username: str
    password: str


class BankIn(BaseModel):
    bank_name: str


class SmsIn(BaseModel):
    body: str
    received_at: Optional[str] = None


class OrderIn(BaseModel):
    amount: float


class HeartbeatIn(BaseModel):
    battery: Optional[int] = None


# ---- 1. Account (APK signup/login) ----

@app.post("/auth/signup")
def signup(data: SignupIn, db: DBSession = Depends(get_db)):
    if db.query(User).count() >= MAX_USERS:
        raise HTTPException(403, "sirf 6 users allowed hain")
    if db.query(User).filter(User.username == data.username).first():
        raise HTTPException(409, "ye username pehle se hai")
    if len(data.password) < 6:
        raise HTTPException(400, "password kam se kam 6 characters ka ho")
    db.add(User(username=data.username, email=data.email,
                pw_hash=hash_password(data.password), bank_name=data.bank_name))
    db.commit()
    notify(f"🆕 Naya signup: {data.username} ({data.bank_name or 'bank baad me'}) — approve karna hai")
    return {"ok": True, "message": "Account ban gaya. Owner approval ke baad login ho sakta hai."}


@app.post("/auth/login")
def login(data: LoginIn, db: DBSession = Depends(get_db)):
    user = db.query(User).filter(User.username == data.username).first()
    if not user or not check_password(data.password, user.pw_hash):
        raise HTTPException(401, "galat username ya password")
    if user.status != "active":
        raise HTTPException(403, f"account {user.status} hai")
    token = secrets.token_urlsafe(32)
    db.add(Session(token_hash=sha(token), user_id=user.id))
    db.commit()
    return {"token": token, "username": user.username, "bank_name": user.bank_name or ""}


@app.put("/auth/bank")
def set_bank(data: BankIn, user: User = Depends(session_user), db: DBSession = Depends(get_db)):
    user.bank_name = data.bank_name.strip()
    db.commit()
    return {"ok": True, "bank_name": user.bank_name}


@app.post("/auth/api-key")
def create_api_key(user: User = Depends(session_user), db: DBSession = Depends(get_db)):
    """Naya API key. Purana apne aap revoke. Key sirf ek baar dikhti hai."""
    key = "gx_" + secrets.token_urlsafe(24)
    user.api_key_hash = sha(key)
    user.api_key_hint = key[-4:]
    db.commit()
    return {"api_key": key, "message": "Ye key save kar lo, dobara nahi dikhegi"}


@app.post("/auth/api-key/revoke")
def revoke_api_key(user: User = Depends(session_user), db: DBSession = Depends(get_db)):
    user.api_key_hash = None
    user.api_key_hint = None
    db.commit()
    return {"ok": True}


@app.get("/me")
def me(user: User = Depends(session_user)):
    return {
        "username": user.username, "bank_name": user.bank_name, "status": user.status,
        "online": user.online, "api_key_hint": user.api_key_hint,
    }


# ---- 2. Phone (APK) ----

@app.post("/app/heartbeat")
def heartbeat(data: HeartbeatIn, user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    was_online = user.online
    user.last_seen = now()
    user.online = True
    db.commit()
    if not was_online:
        notify(f"🟢 {user.username} ka phone wapas ONLINE aaya")
    return {"ok": True}


@app.post("/app/sms")
def ingest_sms(data: SmsIn, user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    """Phone par aaya bank SMS. Yehi se payment record banta hai aur order match hota hai."""
    p = parse_sms(data.body)
    existing = db.query(Payment).filter(Payment.user_id == user.id, Payment.utr == p["utr"]).first()
    if existing:
        return {"ok": True, "duplicate": True, "utr": p["utr"]}

    pay = Payment(user_id=user.id, utr=p["utr"], amount=p["amount"], txn_type=p["txn_type"],
                  bank=user.bank_name or "", sms_time=p["sms_time"], raw_sms=data.body)

    matched = None
    if p["txn_type"] == "credited":
        matched = (db.query(Order)
                   .filter(Order.user_id == user.id, Order.amount == p["amount"],
                           Order.status.in_(["generated", "pending"]), Order.expires_at > now())
                   .order_by(Order.created_at).first())
        if matched:
            matched.status = "confirmed"
            matched.payment_utr = p["utr"]
            pay.order_id = matched.id
    db.add(pay)
    db.commit()
    return {"ok": True, "utr": p["utr"], "amount": p["amount"], "order_confirmed": bool(matched)}


# ---- 3. Payment verify / lookup (bot / web / app, API key se) ----

def payment_view(p: Payment) -> dict:
    return {
        "utr": p.utr, "amount": p.amount, "type": p.txn_type, "bank": p.bank,
        "sms_time": p.sms_time, "received_at": p.received_at.isoformat() + "Z",
        "status": "confirmed" if p.order_id else "received",
        "verified": p.verified,
        "verified_at": p.verified_at.isoformat() + "Z" if p.verified_at else None,
    }


@app.get("/verify")
def verify(utr: str = Query(...), user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    """ONE-TIME: pehli baar verify hoga, dobara aaye to 'used'. Data lookup se hamesha dikhega."""
    p = db.query(Payment).filter(Payment.user_id == user.id, Payment.utr == utr).first()
    if not p:
        raise HTTPException(404, "is UTR ka koi payment record nahi mila")
    if p.verified:
        raise HTTPException(409, {"error": "This UTR has been used", "utr": utr,
                                  "verified_at": p.verified_at.isoformat() + "Z"})
    # Atomic lock: sirf ek request verified karegi
    updated = (db.query(Payment)
               .filter(Payment.id == p.id, Payment.verified == False)  # noqa: E712
               .update({"verified": True, "verified_at": now()}, synchronize_session=False))
    db.commit()
    if updated == 0:
        raise HTTPException(409, {"error": "This UTR has been used", "utr": utr})
    db.refresh(p)
    return {"result": "payment verified", **payment_view(p)}


@app.get("/server")
@app.get("/payment")
def lookup(utr: str = Query(...), user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    """Unlimited lookup: kitni bhi bar dekho, verified lock pe asar nahi."""
    p = db.query(Payment).filter(Payment.user_id == user.id, Payment.utr == utr).first()
    if not p:
        raise HTTPException(404, "is UTR ka koi payment record nahi mila")
    return payment_view(p)


@app.get("/payments")
def list_payments(status: Optional[str] = None, limit: int = 50,
                  user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    q = db.query(Payment).filter(Payment.user_id == user.id).order_by(Payment.received_at.desc())
    rows = [payment_view(p) for p in q.limit(limit).all()]
    if status:
        rows = [r for r in rows if r["status"] == status]
    return rows


# ---- 4. Orders ----

@app.post("/orders")
def create_order(data: OrderIn, user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    db.query(Order).filter(Order.user_id == user.id, Order.status.in_(["generated", "pending"]),
                           Order.expires_at <= now()).update({"status": "expired"}, synchronize_session=False)
    active = {o.amount for o in db.query(Order).filter(
        Order.user_id == user.id, Order.status.in_(["generated", "pending"])).all()}
    amount = round(data.amount, 2)
    while amount in active:
        amount = round(amount + 0.01, 2)
    o = Order(user_id=user.id, amount=amount, status="generated",
              expires_at=now() + timedelta(minutes=ORDER_TTL_MIN))
    db.add(o)
    db.commit()
    return {"order_id": o.id, "amount": o.amount, "status": o.status,
            "expires_at": o.expires_at.isoformat() + "Z"}


@app.get("/orders")
def list_orders(user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    rows = db.query(Order).filter(Order.user_id == user.id).order_by(Order.created_at.desc()).limit(100).all()
    counts = {"generated": 0, "pending": 0, "confirmed": 0, "expired": 0}
    for r in rows:
        counts[r.status] = counts.get(r.status, 0) + 1
    return {"counts": counts, "orders": [
        {"order_id": r.id, "amount": r.amount, "status": r.status, "payment_utr": r.payment_utr,
         "created_at": r.created_at.isoformat() + "Z"} for r in rows]}


# ---- 5. Owner (X-Owner-Key) ----

@app.get("/owner/users", dependencies=[Depends(owner_auth)])
def owner_users(db: DBSession = Depends(get_db)):
    out = []
    for u in db.query(User).all():
        pays = db.query(Payment).filter(Payment.user_id == u.id).all()
        out.append({
            "id": u.id, "username": u.username, "email": u.email, "bank_name": u.bank_name,
            "status": u.status, "online": u.online, "api_key_hint": u.api_key_hint,
            "payments_count": len(pays), "total_amount": round(sum(p.amount for p in pays), 2),
        })
    return out


@app.post("/owner/users/{user_id}/{action}", dependencies=[Depends(owner_auth)])
def owner_user_action(user_id: int, action: str, db: DBSession = Depends(get_db)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "user nahi mila")
    if action == "approve":
        u.status = "active"
    elif action == "block":
        u.status = "blocked"
        u.api_key_hash = None
        u.api_key_hint = None
    elif action == "unblock":
        u.status = "active"
    elif action == "revoke-key":
        u.api_key_hash = None
        u.api_key_hint = None
    elif action == "new-key":
        key = "gx_" + secrets.token_urlsafe(24)
        u.api_key_hash = sha(key)
        u.api_key_hint = key[-4:]
        db.commit()
        return {"api_key": key, "username": u.username}
    else:
        raise HTTPException(400, "action: approve | block | unblock | revoke-key | new-key")
    db.commit()
    return {"ok": True, "status": u.status}


@app.get("/owner/payments", dependencies=[Depends(owner_auth)])
def owner_payments(utr: Optional[str] = None, username: Optional[str] = None,
                   db: DBSession = Depends(get_db)):
    q = db.query(Payment)
    if utr:
        q = q.filter(Payment.utr == utr)
    if username:
        u = db.query(User).filter(User.username == username).first()
        if not u:
            raise HTTPException(404, "user nahi mila")
        q = q.filter(Payment.user_id == u.id)
    rows = q.order_by(Payment.received_at.desc()).limit(500).all()
    users = {u.id: u.username for u in db.query(User).all()}
    return [{**payment_view(p), "username": users.get(p.user_id)} for p in rows]


@app.get("/owner/summary", dependencies=[Depends(owner_auth)])
def owner_summary(db: DBSession = Depends(get_db)):
    orders = db.query(Order).all()
    counts = {"generated": 0, "pending": 0, "confirmed": 0, "expired": 0}
    for o in orders:
        counts[o.status] = counts.get(o.status, 0) + 1
    payments = db.query(Payment).all()
    return {
        "users": db.query(User).count(),
        "online_users": db.query(User).filter(User.online == True).count(),  # noqa: E712
        "orders": counts,
        "payments_total": round(sum(p.amount for p in payments), 2),
        "payments_count": len(payments),
    }


# ---- 6. Owner web panel (/owner) ----

OWNER_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GATEWAY X — Owner</title>
<style>
  :root{--bg:#000;--panel:#0b0b0b;--line:#1f1f1f;--txt:#f5f5f5;--sub:#8a8a8a;--green:#22c55e;--red:#ef4444}
  *{box-sizing:border-box}
  .hidden{display:none !important}
  body{margin:0;background:var(--bg);color:var(--txt);font-family:Inter,system-ui,Segoe UI,Roboto,sans-serif}
  header{display:flex;align-items:center;gap:12px;padding:18px 26px;border-bottom:1px solid var(--line)}
  .logo{width:34px;height:34px;border-radius:10px;background:conic-gradient(from 0deg,var(--green),#fff,var(--green));
        animation:spin 6s linear infinite}
  @keyframes spin{to{transform:rotate(360deg)}}
  h1{font-size:16px;margin:0;letter-spacing:.5px}
  .wrap{max-width:1100px;margin:0 auto;padding:26px}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:18px}
  h2{font-size:13px;color:var(--sub);text-transform:uppercase;letter-spacing:1.2px;margin:0 0 12px}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
  .stat b{display:block;font-size:22px;color:var(--green)}
  .stat span{font-size:12px;color:var(--sub)}
  input{background:#000;border:1px solid var(--line);color:var(--txt);border-radius:10px;padding:10px 12px;font-size:14px;outline:none}
  input:focus{border-color:var(--green)}
  button{background:#000;color:var(--txt);border:1px solid var(--line);border-radius:10px;padding:9px 14px;cursor:pointer;font-size:13px;transition:.15s}
  button:hover{border-color:var(--green);color:var(--green)}
  button.go{background:var(--green);color:#000;border:none;font-weight:600}
  button.go:hover{color:#000;opacity:.9}
  button.danger:hover{border-color:var(--red);color:var(--red)}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{padding:9px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
  th{color:var(--sub);font-weight:500}
  .pill{padding:3px 9px;border-radius:999px;font-size:11px;border:1px solid var(--line)}
  .pill.on{color:var(--green);border-color:var(--green)} .pill.off{color:var(--sub)}
  pre{background:#000;border:1px solid var(--green);color:var(--green);border-radius:12px;padding:14px;
      overflow:auto;font-size:12px;margin:12px 0 0;user-select:none;-webkit-user-select:none}
  .toast{position:fixed;bottom:22px;right:22px;background:#0b0b0b;border:1px solid var(--line);padding:12px 16px;
         border-radius:10px;display:none;z-index:9}
  #login{min-height:100vh;display:flex;align-items:center;justify-content:center}
  #login .card{width:320px;text-align:center}
</style>
</head>
<body>
<div id="login">
  <div class="card">
    <div class="logo" style="margin:0 auto 14px"></div>
    <h2>Owner Key</h2>
    <input id="ok" type="password" placeholder="owner key" style="width:100%;text-align:center"
           onkeydown="if(event.key==='Enter')login()">
    <div style="margin-top:12px"><button class="go" style="width:100%" onclick="login()">Enter</button></div>
  </div>
</div>

<div id="app" class="hidden">
<header><div class="logo"></div><h1>GATEWAY X — OWNER PANEL</h1></header>
<div class="wrap">

  <div class="card">
    <h2>Overview</h2>
    <div class="stats" id="stats"></div>
  </div>

  <div class="card">
    <h2>UTR lookup (sab users me)</h2>
    <div class="row">
      <input id="utrInput" placeholder="UTR daalo, e.g. 206899215004" style="flex:1;min-width:220px">
      <button class="go" onclick="lookupUtr()">Payment dekho</button>
    </div>
    <pre id="utrOut" class="hidden"></pre>
  </div>

  <div class="card">
    <h2>Users (6 slots)</h2>
    <div style="overflow:auto">
    <table>
      <thead><tr><th>User</th><th>Bank</th><th>Status</th><th>Phone</th><th>Payments</th><th>Total ₹</th><th>Actions</th></tr></thead>
      <tbody id="users"></tbody>
    </table>
    </div>
  </div>

  <div class="card">
    <h2>User ke payments</h2>
    <div class="row">
      <input id="userFilter" placeholder="username" style="min-width:200px">
      <button onclick="userPayments()">Dekho</button>
    </div>
    <pre id="userOut" class="hidden"></pre>
  </div>

</div>
</div>
<div class="toast" id="toast"></div>

<script>
let OK = sessionStorage.getItem('gx_ok') || '__AUTO_OWNER_KEY__';
let started = false;

function toast(m, ok=true){
  const t=document.getElementById('toast');
  t.textContent=m; t.style.borderColor = ok?'var(--green)':'var(--red)';
  t.style.display='block'; setTimeout(()=>t.style.display='none',2600);
}
async function call(path, opts={}){
  opts.headers = Object.assign({'Content-Type':'application/json','X-Owner-Key':OK}, opts.headers||{});
  const r = await fetch(path, opts);
  const j = await r.json().catch(()=>({}));
  if(!r.ok){
    const d = j.detail;
    throw new Error(typeof d==='string' ? d : (d && d.error) || 'request failed');
  }
  return j;
}
async function login(){
  OK = document.getElementById('ok').value;
  try{ await call('/owner/summary'); sessionStorage.setItem('gx_ok', OK); enter(); }
  catch(e){ toast('Galat owner key', false); }
}
function enter(){
  document.getElementById('login').classList.add('hidden');
  document.getElementById('app').classList.remove('hidden');
  if(started) return;
  started = true;
  refresh();
  setInterval(refresh, 2000);
}
function show(id, data){
  const el=document.getElementById(id);
  el.classList.remove('hidden'); el.textContent = JSON.stringify(data, null, 2);
}
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

async function refresh(){
  try{
    const s = await call('/owner/summary');
    document.getElementById('stats').innerHTML = [
      ['Users', s.users], ['Online', s.online_users], ['Payments', s.payments_count],
      ['Total ₹', s.payments_total], ['Confirmed', s.orders.confirmed],
      ['Pending', s.orders.pending], ['Generated', s.orders.generated]
    ].map(([k,v])=>`<div class="stat"><b>${esc(v)}</b><span>${esc(k)}</span></div>`).join('');
    const users = await call('/owner/users');
    document.getElementById('users').innerHTML = users.map(u => `
      <tr>
        <td><b>${esc(u.username)}</b><div style="color:var(--sub);font-size:11px">${esc(u.email)}</div></td>
        <td>${esc(u.bank_name||'-')}</td>
        <td>${esc(u.status)}</td>
        <td><span class="pill ${u.online?'on':'off'}">${u.online?'Online':'Offline'}</span></td>
        <td>${esc(u.payments_count)}</td>
        <td>${esc(u.total_amount)}</td>
        <td><div class="row">
          ${u.status==='pending' ? `<button class="go" onclick="act(${u.id},'approve')">Approve</button>` : ''}
          ${u.status==='blocked'
              ? `<button onclick="act(${u.id},'unblock')">Unblock</button>`
              : `<button class="danger" onclick="act(${u.id},'block')">Block</button>`}
          <button onclick="newKey(${u.id}, '${esc(u.username)}')">New key</button>
          <button onclick="act(${u.id},'revoke-key')">Revoke</button>
        </div></td>
      </tr>`).join('') || '<tr><td colspan="7" style="color:var(--sub)">Abhi koi user nahi.</td></tr>';
  }catch(e){}
}

async function act(id, action){
  try{ await call(`/owner/users/${id}/${action}`, {method:'POST'}); toast('Done: '+action); refresh(); }
  catch(e){ toast(e.message, false); }
}
async function newKey(id, name){
  try{
    const r = await call(`/owner/users/${id}/new-key`, {method:'POST'});
    show('userOut', {user: name, api_key: r.api_key, note: 'Ye key ek baar dikhti hai'});
    toast('Nayi key bani');
    refresh();
  }catch(e){ toast(e.message, false); }
}

async function lookupUtr(){
  const utr = document.getElementById('utrInput').value.trim();
  if(!utr){ toast('UTR daalo', false); return; }
  try{
    const rows = await call('/owner/payments?utr='+encodeURIComponent(utr));
    if(!rows.length){ toast('Is UTR ka payment nahi mila', false); return; }
    show('utrOut', rows.length===1 ? rows[0] : rows);
  }catch(e){ toast(e.message, false); }
}
async function userPayments(){
  const u = document.getElementById('userFilter').value.trim();
  if(!u){ toast('Username daalo', false); return; }
  try{
    const rows = await call('/owner/payments?username='+encodeURIComponent(u));
    show('userOut', rows);
  }catch(e){ toast(e.message, false); }
}

// Pehle se login hai to seedha dashboard
if(OK){
  call('/owner/summary').then(enter).catch(()=>{ sessionStorage.removeItem('gx_ok'); OK=''; });
}
</script>
</body>
</html>
"""


@app.get("/owner", response_class=HTMLResponse)
def owner_page():
    # Normal link: koi auto-key nahi, manually owner key daalni padegi.
    return OWNER_HTML.replace("'__AUTO_OWNER_KEY__'", "''")


@app.get(f"/{OWNER_SECRET_PATH}", response_class=HTMLResponse)
def owner_secret_page():
    """
    Secret direct-entry link: <server-url>/ownervanshx008
    Isme OWNER_KEY server-side khud fill ho jaata hai, isliye panel seedha
    khul jaata hai, key type karne ki zaroorat nahi padti.
    Sirf jisko ye secret URL pata hai wahi isse use kar sakta hai, isliye
    is link ko kisi ke sath share mat karo.
    """
    auto_html = OWNER_HTML.replace("'__AUTO_OWNER_KEY__'", repr(OWNER_KEY))
    return auto_html


@app.get("/")
def root():
    return {"service": "GATEWAY X", "status": "running", "owner_panel": "/owner"}


# ---------------- Run (panel / local) ----------------

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("SERVER_PORT") or os.environ.get("PORT") or 8000)
    uvicorn.run(app, host="0.0.0.0", port=port)

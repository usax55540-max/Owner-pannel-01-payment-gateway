# main.py — GATEWAY X server (6 users, single owner)
#
# Run:
#   OWNER_KEY=strong-owner-key python -m uvicorn main:app --host 0.0.0.0 --port 8000
#
# Optional Telegram alerts:
#   TG_BOT_TOKEN=... TG_CHAT_ID=...

import hashlib
import os
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import (Boolean, Column, DateTime, Float, ForeignKey, Integer,
                        String, Text, UniqueConstraint, create_engine)
from sqlalchemy.orm import Session as DBSession, declarative_base, sessionmaker
from fastapi.responses import HTMLResponse
from owner_panel import OWNER_HTML

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./gatewayx.db")
OWNER_KEY = os.environ.get("OWNER_KEY", "change-me-owner-key")
TG_BOT_TOKEN = os.environ.get("TG_BOT_TOKEN", "")
TG_CHAT_ID = os.environ.get("TG_CHAT_ID", "")
MAX_USERS = 6
OFFLINE_AFTER_SEC = 120       # itni der heartbeat na aaye to offline
ORDER_TTL_MIN = 15            # order kitne minute tak pending rahe

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {},
)
SessionLocal = sessionmaker(bind=engine, autoflush=False)
Base = declarative_base()


def now():
    return datetime.utcnow()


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
    api_key_hint = Column(String(12), nullable=True)  # last 4 chars, UI me dikhane ke liye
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
    txn_type = Column(String(10))          # debited | credited
    bank = Column(String(100), default="")
    sms_time = Column(String(60), default="")  # SMS me jo time likha tha
    raw_sms = Column(Text)
    received_at = Column(DateTime, default=now)
    order_id = Column(Integer, nullable=True)
    verified = Column(Boolean, default=False)   # /verify se one-time lock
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


# ---------------- App ----------------

app = FastAPI(title="GATEWAY X", version="1.0.0")


class SignupIn(BaseModel):
    username: str
    email: str
    password: str
    bank_name: str


class LoginIn(BaseModel):
    username: str
    password: str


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
        raise HTTPException(403, "sirf 4 users allowed hain")
    if db.query(User).filter(User.username == data.username).first():
        raise HTTPException(409, "ye username pehle se hai")
    if len(data.password) < 6:
        raise HTTPException(400, "password kam se kam 6 characters ka ho")
    db.add(User(username=data.username, email=data.email,
                pw_hash=hash_password(data.password), bank_name=data.bank_name))
    db.commit()
    notify(f"🆕 Naya signup: {data.username} ({data.bank_name}) — approve karna hai")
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
    return {"token": token, "username": user.username, "bank_name": user.bank_name}


@app.post("/auth/api-key")
def create_api_key(user: User = Depends(session_user), db: DBSession = Depends(get_db)):
    """Naya API key banata hai. Purana automatically revoke ho jata hai. Key sirf ek baar dikhti hai."""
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
                  bank=user.bank_name, sms_time=p["sms_time"], raw_sms=data.body)

    # Credit SMS ko order se match karo (same amount, active order)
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


# ---- 3. Payment verify / lookup (bot / web, API key se) ----

def payment_view(p: Payment) -> dict:
    return {
        "utr": p.utr, "amount": p.amount, "type": p.txn_type, "bank": p.bank,
        "sms_time": p.sms_time, "received_at": p.received_at.isoformat() + "Z",
        "status": "confirmed" if p.order_id else "received",
        "verified": p.verified, "verified_at": p.verified_at.isoformat() + "Z" if p.verified_at else None,
    }


@app.get("/verify")
def verify(utr: str = Query(...), user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    """ONE-TIME: pehli baar verify hoga, dobara aaye to 'used' bolega. Data pehle bhi dikhega (lookup se)."""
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
    """Unlimited lookup: kitni bhi bar dekho, verified lock nahi hota."""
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


# ---- 4. Orders (bot generate karega, status dekhega) ----

@app.post("/orders")
def create_order(data: OrderIn, user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    # Expired orders ko expire karo
    db.query(Order).filter(Order.user_id == user.id, Order.status.in_(["generated", "pending"]),
                           Order.expires_at <= now()).update({"status": "expired"}, synchronize_session=False)
    # Unique amount: base + paise offset jab tak active order se collide na ho
    active = {o.amount for o in db.query(Order).filter(
        Order.user_id == user.id, Order.status.in_(["generated", "pending"])).all()}
    amount = round(data.amount, 2)
    while amount in active:
        amount = round(amount + 0.01, 2)
    o = Order(user_id=user.id, amount=amount, status="generated",
              expires_at=now() + timedelta(minutes=ORDER_TTL_MIN))
    db.add(o)
    db.commit()
    return {"order_id": o.id, "amount": o.amount, "status": o.status, "expires_at": o.expires_at.isoformat() + "Z"}


@app.get("/orders")
def list_orders(user: User = Depends(api_key_user), db: DBSession = Depends(get_db)):
    rows = db.query(Order).filter(Order.user_id == user.id).order_by(Order.created_at.desc()).limit(100).all()
    counts = {"generated": 0, "pending": 0, "confirmed": 0, "expired": 0}
    for r in rows:
        counts[r.status] = counts.get(r.status, 0) + 1
    return {"counts": counts, "orders": [
        {"order_id": r.id, "amount": r.amount, "status": r.status, "payment_utr": r.payment_utr,
         "created_at": r.created_at.isoformat() + "Z"} for r in rows]}


# ---- 5. Owner (sirf tum, X-Owner-Key) ----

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
    else:
        raise HTTPException(400, "action: approve | block | unblock | revoke-key")
    db.commit()
    return {"ok": True, "status": u.status}


@app.post("/owner/users/{user_id}/new-key", dependencies=[Depends(owner_auth)])
def owner_new_key(user_id: int, db: DBSession = Depends(get_db)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "user nahi mila")
    key = "gx_" + secrets.token_urlsafe(24)
    u.api_key_hash = sha(key)
    u.api_key_hint = key[-4:]
    db.commit()
    return {"api_key": key, "username": u.username}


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


# ---------------- Background: offline alert ----------------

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


@app.get("/owner", response_class=HTMLResponse)
def owner_page():
    return OWNER_HTML


@app.on_event("startup")
def start_monitor():
    threading.Thread(target=offline_monitor, daemon=True).start()

from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import (
    Column, Integer, String, Float, DateTime,
    Boolean, create_engine
)
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from datetime import datetime
from dotenv import load_dotenv
from groq import Groq
import os
import json
import hashlib
import secrets
import hmac


# ==========================================
# 1. ENVIRONMENT AND GROQ AI CONFIGURATION
# ==========================================

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

load_dotenv(BASE_DIR / ".env", override=True)

GROQ_API_KEY = os.getenv("GROQ_API_KEY")

print("GROQ KEY FOUND:", bool(GROQ_API_KEY))

groq_client = (
    Groq(api_key=GROQ_API_KEY)
    if GROQ_API_KEY
    else None
)


def get_ai_risk_analysis(risk_score, decision, reasons):

    if groq_client is None:
        return "Groq API key is not configured."

    try:
        response = groq_client.chat.completions.create(
            model="openai/gpt-oss-20b",
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a transaction security analyst. "
                        "Explain transaction risk in simple English. "
                        "Analyse only the supplied indicators. "
                        "Never change the backend risk score "
                        "or security decision."
                    )
                },
                {
                    "role": "user",
                    "content": (
                        f"Risk score: {risk_score}/90\n"
                        f"Backend decision: {decision}\n"
                        f"Risk indicators: "
                        f"{', '.join(reasons) if reasons else 'None'}\n"
                        "Provide a short explanation and recommendation."
                    )
                }
            ],
            max_completion_tokens=250
        )

        return (
            response.choices[0].message.content
            or "AI did not return an explanation."
        )

    except Exception as e:
        print("Groq API Error:", str(e))
        return "AI analysis temporarily unavailable."


# ==========================================
# 2. DATABASE CONFIGURATION
# ==========================================

DATABASE_URL = "sqlite:///./setu_raksha.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


# ==========================================
# 3. TRANSACTIONS TABLE
# ==========================================

class TransactionRecord(Base):

    __tablename__ = "transactions"

    id = Column(Integer, primary_key=True, index=True)
    transaction_id = Column(String, unique=True, index=True)
    sender = Column(String)
    receiver = Column(String)
    amount = Column(Float)
    risk_score = Column(Integer)
    decision = Column(String)
    reasons = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)


# ==========================================
# 4. CUSTOMERS TABLE
# ==========================================

class Customer(Base):

    __tablename__ = "customers"

    id = Column(Integer, primary_key=True, index=True)
    customer_id = Column(String, unique=True, index=True)
    name = Column(String)
    pin_hash = Column(String)
    biometric_enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


# ==========================================
# 5. PAYMENT ATTEMPTS TABLE
# ==========================================

class PaymentAttempt(Base):

    __tablename__ = "payment_attempts"

    id = Column(Integer, primary_key=True, index=True)
    transaction_id = Column(String, unique=True, index=True)
    customer_id = Column(String)
    status = Column(String, default="HOLD")
    biometric_result = Column(String, default="PENDING")
    created_at = Column(DateTime, default=datetime.utcnow)


# ==========================================
# 6. VERIFICATION LOGS TABLE
# ==========================================

class VerificationLog(Base):

    __tablename__ = "verification_logs"

    id = Column(Integer, primary_key=True, index=True)
    customer_id = Column(String, index=True)
    transaction_id = Column(String, nullable=True)
    verification_method = Column(String)
    result = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)


# ==========================================
# 7. CREATE DATABASE TABLES
# ==========================================

Base.metadata.create_all(bind=engine)


# ==========================================
# 8. PIN HASHING FUNCTIONS
# ==========================================

def hash_pin(pin, salt=None):

    if salt is None:
        salt = secrets.token_hex(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode(),
        salt.encode(),
        200000
    ).hex()

    return f"{salt}${hashed}"


def check_pin(pin, stored_hash):

    salt, original_hash = stored_hash.split("$")

    new_hash = hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode(),
        salt.encode(),
        200000
    ).hex()

    return hmac.compare_digest(
        new_hash,
        original_hash
    )


# ==========================================
# 9. CREATE DEMO CUSTOMERS
# ==========================================

def create_demo_customers():

    db = SessionLocal()

    try:

        if db.query(Customer).count() == 0:

            demo_customers = [
                ("SR001", "Demo Customer 1", "1234"),
                ("SR002", "Demo Customer 2", "2345"),
                ("SR003", "Demo Customer 3", "3456"),
                ("SR004", "Demo Customer 4", "4567"),
                ("SR005", "Demo Customer 5", "5678"),
                ("SR006", "Demo Customer 6", "6789"),
                ("SR007", "Demo Customer 7", "7890"),
                ("SR008", "Demo Customer 8", "8901"),
                ("SR009", "Demo Customer 9", "9012"),
                ("SR010", "Demo Customer 10", "0123")
            ]

            for customer_id, name, pin in demo_customers:

                customer = Customer(
                    customer_id=customer_id,
                    name=name,
                    pin_hash=hash_pin(pin),
                    biometric_enabled=True
                )

                db.add(customer)

            db.commit()

    finally:
        db.close()


create_demo_customers()


# ==========================================
# 10. FASTAPI APPLICATION
# ==========================================

app = FastAPI(title="SETU-RAKSHA")


# ==========================================
# 11. CORS CONFIGURATION
# ==========================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"]
)


# ==========================================
# 12. DATABASE CONNECTION
# ==========================================

def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()


# ==========================================
# 13. REQUEST MODELS
# ==========================================

class Transaction(BaseModel):

    sender: str
    receiver: str
    amount: float

    is_sim_swap: bool = False
    is_new_device: bool = False
    is_pin_reset_recently: bool = False

    customer_id: str | None = None


class PinVerification(BaseModel):

    customer_id: str
    pin: str


class BiometricVerification(BaseModel):

    customer_id: str
    transaction_id: str
    matched: bool
class PinReset(BaseModel):

    customer_id: str
    new_pin: str
    demo_verification_completed: bool = False
# ==========================================
# 14. HOME API
# ==========================================

@app.get("/")
def home():
    return {
        "project": "SETU-RAKSHA",
        "status": "Backend Running"
    }


# ==========================================
# 15. HEALTH CHECK
# ==========================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "database": "connected",
        "groq_configured": groq_client is not None
    }


# ==========================================
# 16. GET ALL CUSTOMERS
# ==========================================

@app.get("/customers")
def get_customers(db: Session = Depends(get_db)):

    customers = db.query(Customer).order_by(
        Customer.customer_id
    ).all()

    return [
        {
            "customer_id": c.customer_id,
            "name": c.name,
            "biometric_enabled": c.biometric_enabled
        }
        for c in customers
    ]


# ==========================================
# 17. VERIFY CUSTOMER PIN
# ==========================================

@app.post("/verify-pin")
def verify_pin(
    data: PinVerification,
    db: Session = Depends(get_db)
):

    customer = db.query(Customer).filter(
        Customer.customer_id == data.customer_id
    ).first()

    if not customer:
        raise HTTPException(
            status_code=404,
            detail="Customer not found"
        )

    success = check_pin(
        data.pin,
        customer.pin_hash
    )

    db.add(
        VerificationLog(
            customer_id=data.customer_id,
            verification_method="PIN",
            result="SUCCESS" if success else "FAILED"
        )
    )

    db.commit()

    if not success:
        raise HTTPException(
            status_code=401,
            detail="Incorrect demo PIN"
        )

    return {
        "customer_id": customer.customer_id,
        "pin_status": "VERIFIED",
        "message": "Demo PIN verified successfully"
    }
@app.post("/reset-pin")
def reset_pin(
    data: PinReset,
    db: Session = Depends(get_db)
):
    if not data.demo_verification_completed:
        raise HTTPException(
            status_code=403,
            detail="Complete demo identity verification first"
        )

    if not data.new_pin.isdigit() or len(data.new_pin) != 4:
        raise HTTPException(
            status_code=400,
            detail="New PIN must contain exactly 4 digits"
        )

    customer = db.query(Customer).filter(
        Customer.customer_id == data.customer_id
    ).first()

    if not customer:
        raise HTTPException(
            status_code=404,
            detail="Customer not found"
        )

    customer.pin_hash = hash_pin(data.new_pin)

    db.add(
        VerificationLog(
            customer_id=data.customer_id,
            verification_method="PIN_RESET",
            result="SUCCESS"
        )
    )

    db.commit()

    return {
        "message": "Demo PIN updated successfully",
        "customer_id": customer.customer_id
    }
# ==========================================
# 18. TRANSACTION RISK ANALYSIS
# ==========================================

@app.post("/analyze-transaction")
def analyze_transaction(
    tx: Transaction,
    db: Session = Depends(get_db)
):

    # Verify customer if customer ID is provided

    if tx.customer_id:

        customer = db.query(Customer).filter(
            Customer.customer_id == tx.customer_id
        ).first()

        if not customer:
            raise HTTPException(
                status_code=404,
                detail="Customer not found"
            )

    # Calculate risk score

    risk_score = 0
    reasons = []

    if tx.is_sim_swap:
        risk_score += 30
        reasons.append("SIM Swap Detected")

    if tx.is_new_device:
        risk_score += 25
        reasons.append("New Device Detected")

    if tx.is_pin_reset_recently:
        risk_score += 20
        reasons.append("Recent UPI PIN Reset")

    if tx.amount > 10000:
        risk_score += 15
        reasons.append("Large Transaction")

    # Backend decision is authoritative

    if risk_score >= 75:
        decision = "BLOCK"

    elif risk_score >= 25:
        decision = "VERIFY"

    else:
        decision = "ALLOW"

    # Get AI explanation

    ai_analysis = get_ai_risk_analysis(
        risk_score,
        decision,
        reasons
    )

    # Generate transaction ID

    transaction_id = (
        f"SR-{datetime.now().strftime('%Y%m%d%H%M%S%f')}"
    )

    # Save transaction

    record = TransactionRecord(
        transaction_id=transaction_id,
        sender=tx.sender,
        receiver=tx.receiver,
        amount=tx.amount,
        risk_score=risk_score,
        decision=decision,
        reasons=json.dumps(reasons)
    )

    db.add(record)

    # Create payment attempt

    payment = PaymentAttempt(
        transaction_id=transaction_id,
        customer_id=tx.customer_id or tx.sender,
        status="BLOCKED" if decision == "BLOCK" else "HOLD",
        biometric_result="PENDING"
    )

    db.add(payment)
    db.commit()

    return {
        "transaction_id": transaction_id,
        "risk_score": risk_score,
        "maximum_risk_score": 90,
        "decision": decision,
        "payment_status": payment.status,
        "reasons": reasons,
        "ai_analysis": ai_analysis,
        "message": "Payment is not completed yet"
    }


# ==========================================
# 19. SIMULATED BIOMETRIC VERIFICATION
# ==========================================

@app.post("/verify-biometric")
def verify_biometric(
    data: BiometricVerification,
    db: Session = Depends(get_db)
):

    customer = db.query(Customer).filter(
        Customer.customer_id == data.customer_id
    ).first()

    if not customer:
        raise HTTPException(
            status_code=404,
            detail="Customer not found"
        )

    if not customer.biometric_enabled:
        raise HTTPException(
            status_code=403,
            detail="Biometric verification is disabled"
        )

    transaction = db.query(TransactionRecord).filter(
        TransactionRecord.transaction_id == data.transaction_id
    ).first()

    payment = db.query(PaymentAttempt).filter(
        PaymentAttempt.transaction_id == data.transaction_id
    ).first()

    if not transaction or not payment:
        raise HTTPException(
            status_code=404,
            detail="Transaction not found"
        )

    if payment.customer_id != data.customer_id:
        raise HTTPException(
            status_code=403,
            detail="Customer does not own this payment"
        )

    # BLOCK decisions cannot be approved by biometric demo

    if transaction.decision == "BLOCK":

        payment.status = "BLOCKED"
        payment.biometric_result = "NOT_AUTHORIZED"
        result = "BLOCKED"

    elif not data.matched:

        payment.status = "HOLD"
        payment.biometric_result = "FAILED"
        result = "HOLD"

    else:

        payment.status = "SUCCESS"
        payment.biometric_result = "MATCHED"
        result = "SUCCESS"

    db.add(
        VerificationLog(
            customer_id=data.customer_id,
            transaction_id=data.transaction_id,
            verification_method="BIOMETRIC",
            result=result
        )
    )

    db.commit()

    return {
        "transaction_id": data.transaction_id,
        "biometric_result": payment.biometric_result,
        "payment_status": payment.status,
        "message": (
            "Payment successful"
            if payment.status == "SUCCESS"
            else "Payment is on HOLD or BLOCKED"
        ),
        "note": "Biometric matching is simulated in this prototype."
    }


# ==========================================
# 20. GET PAYMENT STATUS
# ==========================================

@app.get("/payment-status/{transaction_id}")
def get_payment_status(
    transaction_id: str,
    db: Session = Depends(get_db)
):

    payment = db.query(PaymentAttempt).filter(
        PaymentAttempt.transaction_id == transaction_id
    ).first()

    if not payment:
        raise HTTPException(
            status_code=404,
            detail="Payment not found"
        )

    return {
        "transaction_id": payment.transaction_id,
        "customer_id": payment.customer_id,
        "payment_status": payment.status,
        "biometric_result": payment.biometric_result
    }


# ==========================================
# 21. GET ALL PAYMENT ATTEMPTS
# ==========================================

@app.get("/payment-attempts")
def get_payment_attempts(
    db: Session = Depends(get_db)
):

    payments = db.query(PaymentAttempt).order_by(
        PaymentAttempt.id.desc()
    ).all()

    return [
        {
            "transaction_id": p.transaction_id,
            "customer_id": p.customer_id,
            "status": p.status,
            "biometric_result": p.biometric_result,
            "created_at": p.created_at
        }
        for p in payments
    ]


# ==========================================
# 22. GET ALL TRANSACTIONS
# ==========================================

@app.get("/transactions")
def get_transactions(
    db: Session = Depends(get_db)
):

    transactions = db.query(TransactionRecord).order_by(
        TransactionRecord.id.desc()
    ).all()

    return [
        {
            "transaction_id": t.transaction_id,
            "sender": t.sender,
            "receiver": t.receiver,
            "amount": t.amount,
            "risk_score": t.risk_score,
            "decision": t.decision,
            "reasons": json.loads(t.reasons or "[]"),
            "created_at": t.created_at
        }
        for t in transactions
    ]


# ==========================================
# 23. GET VERIFICATION LOGS
# ==========================================

@app.get("/verification-logs")
def get_verification_logs(
    db: Session = Depends(get_db)
):

    logs = db.query(VerificationLog).order_by(
        VerificationLog.id.desc()
    ).all()

    return [
        {
            "customer_id": log.customer_id,
            "transaction_id": log.transaction_id,
            "verification_method": log.verification_method,
            "result": log.result,
            "created_at": log.created_at
        }
        for log in logs
    ]    
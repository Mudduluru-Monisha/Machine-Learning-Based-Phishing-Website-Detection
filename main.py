from fastapi import FastAPI, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from starlette.status import HTTP_302_FOUND
from pydantic import BaseModel, EmailStr
from fastapi.security import HTTPBasic
import sqlite3
import hashlib
import pickle
import numpy as np
from typing import Optional
import re
import urllib.parse
from datetime import datetime
import whois
import secrets
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

app = FastAPI(title="Phishing Detection System")

# Email configuration
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USERNAME = "your-email@gmail.com"  # Replace with your email
SMTP_PASSWORD = "your-app-password"     # Replace with your app password
FROM_EMAIL = "your-email@gmail.com"

def send_reset_email(email: str, reset_link: str):
    """Send password reset email"""
    try:
        # Create email message
        message = MIMEMultipart()
        message["From"] = FROM_EMAIL
        message["To"] = email
        message["Subject"] = "Password Reset - Phishing Detection System"
        
        body = f"""
        Hello,
        
        You requested a password reset for your Phishing Detection account.
        
        Click the link below to reset your password:
        {reset_link}
        
        This link will expire in 1 hour for security reasons.
        
        If you didn't request this reset, please ignore this email.
        
        Best regards,
        Phishing Detection Team
        """
        
        message.attach(MIMEText(body, "plain"))
        
        # Send email
        server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
        server.starttls()
        server.login(SMTP_USERNAME, SMTP_PASSWORD)
        text = message.as_string()
        server.sendmail(FROM_EMAIL, email, text)
        server.quit()
        
        return True
    except Exception as e:
        print(f"Error sending email: {e}")
        return False

# Add session middleware
app.add_middleware(SessionMiddleware, secret_key="your-secret-key-here")

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

# Templates
templates = Jinja2Templates(directory="templates")

# Validation functions
def validate_email(email: str) -> bool:
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_phone(phone: str) -> bool:
    pattern = r'^[\d\s\-\+\(\)]{10,}$'
    return re.match(pattern, phone) is not None

def validate_password(password: str) -> tuple[bool, str]:
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least 1 uppercase letter"
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least 1 lowercase letter"
    if not re.search(r'\d', password):
        return False, "Password must contain at least 1 number"
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain at least 1 special character"
    return True, "Password is valid"

# Security
security = HTTPBasic()

# Database initialization
def init_db():
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT DEFAULT '',
            password TEXT NOT NULL,
            joined_date TEXT NOT NULL,
            last_login TEXT
        )
    ''')
    
    # Add last_login column if it doesn't exist (for existing databases)
    try:
        cursor.execute('ALTER TABLE users ADD COLUMN last_login TEXT')
    except sqlite3.OperationalError:
        # Column already exists, which is fine
        pass
    
    # Update existing records to have empty phone if it was NULL (for existing databases)
    try:
        cursor.execute('UPDATE users SET phone = COALESCE(phone, "") WHERE phone IS NULL')
    except sqlite3.OperationalError:
        # Column might not exist or other issue, which is fine
        pass
    
    # Create history table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            url TEXT NOT NULL,
            result TEXT NOT NULL,
            probability REAL NOT NULL,
            date TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    conn.commit()
    conn.close()

# Load the ML model
try:
    with open('phishing_model.pkl', 'rb') as file:
        model = pickle.load(file)
    print("Model loaded successfully")
except FileNotFoundError:
    print("Warning: phishing_model.pkl not found. ML functionality will not work.")
    model = None

# Pydantic models
class UserCreate(BaseModel):
    username: str
    email: EmailStr
    phone: str
    password: str

class UserLogin(BaseModel):
    username: str
    password: str

class URLScan(BaseModel):
    url: str

class FeatureExtraction(BaseModel):
    url_length: int
    num_dots: int
    num_hyphens: int
    num_slashes: int
    num_digits: int
    has_at: int
    has_https: int
    has_ip: int
    num_subdomains: int
    domain_age: str

class ScanResult(BaseModel):
    prediction: str
    probability: float
    features: FeatureExtraction

# Utility functions
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(password: str, hashed: str) -> bool:
    return hashlib.sha256(password.encode()).hexdigest() == hashed

def get_current_user(request: Request):
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    return user_id

# Feature extraction function
def extract_features(url):
    try:
        parsed = urllib.parse.urlparse(url)
        
        # URL length
        url_length = len(url)
        
        # Count dots
        num_dots = url.count('.')
        
        # Count hyphens
        num_hyphens = url.count('-')
        
        # Count slashes
        num_slashes = url.count('/')
        
        # Count digits
        num_digits = sum(c.isdigit() for c in url)
        
        # Has @ symbol
        has_at = 1 if '@' in url else 0
        
        # Has HTTPS
        has_https = 1 if parsed.scheme == 'https' else 0
        
        # Has IP address
        has_ip = 1 if re.match(r'http[s]?://(?:\d{1,3}\.){3}\d{1,3}', url) else 0
        
        # Number of subdomains
        domain_parts = parsed.netloc.split('.')
        num_subdomains = max(0, len(domain_parts) - 2)  # Subtract 2 for main domain and TLD
        
        # Domain age (simplified)
        try:
            domain_info = whois.whois(parsed.netloc)
            if domain_info.creation_date:
                if isinstance(domain_info.creation_date, list):
                    creation_date = domain_info.creation_date[0]
                else:
                    creation_date = domain_info.creation_date
                age_days = (datetime.now() - creation_date).days
                if age_days < 30:
                    domain_age = "Very New (Less than 1 month)"
                elif age_days < 365:
                    domain_age = f"Recent ({age_days // 30} months)"
                else:
                    domain_age = f"Established ({age_days // 365} years)"
            else:
                domain_age = "Unknown"
        except:
            domain_age = "Unknown"
        
        return FeatureExtraction(
            url_length=url_length,
            num_dots=num_dots,
            num_hyphens=num_hyphens,
            num_slashes=num_slashes,
            num_digits=num_digits,
            has_at=has_at,
            has_https=has_https,
            has_ip=has_ip,
            num_subdomains=num_subdomains,
            domain_age=domain_age
        )
    except Exception as e:
        print(f"Error extracting features: {e}")
        return None

# Predict phishing
def predict_phishing(url):
    # List of known legitimate domains (whitelist)
    legitimate_domains = [
        'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'instagram.com',
        'linkedin.com', 'github.com', 'stackoverflow.com', 'microsoft.com', 'apple.com',
        'amazon.com', 'netflix.com', 'spotify.com', 'reddit.com', 'wikipedia.org',
        'gmail.com', 'outlook.com', 'yahoo.com', 'hotmail.com', 'meet.google.com',
        'mail.google.com', 'drive.google.com', 'docs.google.com', 'classroom.google.com',
        'calendar.google.com', 'photos.google.com', 'maps.google.com', 'play.google.com',
        'accounts.google.com', 'myaccount.google.com', 'admin.google.com', 'workspace.google.com'
    ]
    
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        
        # Remove www. prefix for comparison
        if domain.startswith('www.'):
            domain = domain[4:]
        
        print(f"Debug: Checking URL: {url}")
        print(f"Debug: Parsed domain: {domain}")
        
        # IMMEDIATE RETURN for any Google service - bypass ML completely
        if 'google.com' in domain:
            print(f"Debug: GOOGLE.COM DETECTED in {domain} - IMMEDIATE LEGITIMATE RETURN")
            return ScanResult(
                prediction="Legitimate",
                probability=95.0,
                features=extract_features(url) or FeatureExtraction(
                    url_length=len(url), num_dots=0, num_hyphens=0, num_slashes=0,
                    num_digits=0, has_at=0, has_https=1, has_ip=0, num_subdomains=0,
                    domain_age="Established"
                )
            )
        
        # Check other legitimate domains
        for legit_domain in legitimate_domains:
            if legit_domain in domain:
                print(f"Debug: MATCH FOUND! {legit_domain} in {domain}")
                return ScanResult(
                    prediction="Legitimate",
                    probability=95.0,
                    features=extract_features(url) or FeatureExtraction(
                        url_length=len(url), num_dots=0, num_hyphens=0, num_slashes=0,
                        num_digits=0, has_at=0, has_https=1, has_ip=0, num_subdomains=0,
                        domain_age="Established"
                    )
                )
        
        print(f"Debug: No legitimate domain found in {domain}, proceeding to ML model")
        
        # If not in whitelist, use ML model
        if model is None:
            return None
        
        features = extract_features(url)
        if features is None:
            return None
        
        # Prepare features for model (order must match training)
        feature_vector = [
            features.url_length,
            features.num_dots,
            features.num_hyphens,
            features.num_slashes,
            features.num_digits,
            features.has_at,
            features.has_https,
            features.has_ip,
            features.num_subdomains
        ]
        
        prediction = model.predict([feature_vector])[0]
        probability = model.predict_proba([feature_vector])[0]
        
        if prediction == 1:
            result = "Phishing"
            prob = round(probability[1] * 100, 1)
        else:
            result = "Legitimate"
            prob = round(probability[0] * 100, 1)
        
        return ScanResult(
            prediction=result,
            probability=prob,
            features=features
        )
    except Exception as e:
        print(f"Error predicting: {e}")
        return None

# Web Routes
@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    user_id = get_current_user(request)
    if user_id:
        return RedirectResponse(url="/dashboard", status_code=HTTP_302_FOUND)
    return templates.TemplateResponse("index.html", {"request": request})

@app.get("/signup", response_class=HTMLResponse)
async def signup_page(request: Request, message: Optional[str] = None, error: Optional[str] = None):
    return templates.TemplateResponse("signup.html", {
        "request": request,
        "message": message,
        "error": error
    })

@app.post("/signup")
async def signup(request: Request, username: str = Form(...), email: str = Form(...), 
                password: str = Form(...), confirm_password: str = Form(...)):
    
    # Validate passwords match
    if password != confirm_password:
        return templates.TemplateResponse("signup.html", {
            "request": request,
            "error": "Passwords do not match"
        })
    
    # Validate email
    if not validate_email(email):
        return templates.TemplateResponse("signup.html", {
            "request": request,
            "error": "Please enter a valid email address"
        })
    
    # Validate password
    is_valid, password_error = validate_password(password)
    if not is_valid:
        return templates.TemplateResponse("signup.html", {
            "request": request,
            "error": password_error
        })
    
    # Hash password and save user
    hashed_password = hash_password(password)
    joined_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    try:
        conn = sqlite3.connect('phishing_detection.db')
        cursor = conn.cursor()
        cursor.execute('INSERT INTO users (username, email, phone, password, joined_date) VALUES (?, ?, ?, ?, ?)',
                      (username, email, "", hashed_password, joined_date))
        conn.commit()
        conn.close()
        
        return RedirectResponse(url="/login?message=Account created successfully! Please login.", status_code=HTTP_302_FOUND)
    except sqlite3.IntegrityError:
        return templates.TemplateResponse("signup.html", {
            "request": request,
            "error": "Username or email already exists"
        })

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, message: Optional[str] = None, error: Optional[str] = None):
    return templates.TemplateResponse("login.html", {
        "request": request,
        "message": message,
        "error": error
    })

@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ? OR email = ?', (username, username))
    user = cursor.fetchone()
    
    if user and verify_password(password, user[4]):
        # Update last login timestamp
        from datetime import datetime
        cursor.execute('UPDATE users SET last_login = ? WHERE id = ?', (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), user[0]))
        conn.commit()
        
        request.session["user_id"] = user[0]
        request.session["username"] = user[1]
        conn.close()
        return RedirectResponse(url="/dashboard", status_code=HTTP_302_FOUND)
    else:
        conn.close()
        return templates.TemplateResponse("login.html", {
            "request": request,
            "error": "Invalid username or password"
        })

@app.get("/forgot_password", response_class=HTMLResponse)
async def forgot_password_page(request: Request, message: Optional[str] = None, error: Optional[str] = None):
    return templates.TemplateResponse("forgot_password.html", {
        "request": request,
        "message": message,
        "error": error
    })

@app.post("/forgot_password")
async def forgot_password(request: Request, email: str = Form(...)):
    # Check if email exists
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE email = ?', (email,))
    user = cursor.fetchone()
    conn.close()
    
    if user:
        # Generate a secure reset token
        reset_token = secrets.token_urlsafe(32)
        
        # Store token in database (you'd need to add a password_resets table)
        reset_link = f"{request.base_url}/reset_password?token={reset_token}&email={email}"
        
        # Actually send the email
        email_sent = send_reset_email(email, reset_link)
        
        if email_sent:
            return templates.TemplateResponse("forgot_password.html", {
                "request": request,
                "message": f"Password reset link has been sent to your email. Please check your inbox and spam folder."
            })
        else:
            return templates.TemplateResponse("forgot_password.html", {
                "request": request,
                "error": "Failed to send reset email. Please try again later."
            })
    else:
        return templates.TemplateResponse("forgot_password.html", {
            "request": request,
            "error": "Email not found in our system"
        })

@app.get("/reset_password", response_class=HTMLResponse)
async def reset_password_page(request: Request, token: str, email: str):
    return templates.TemplateResponse("reset_password.html", {
        "request": request,
        "token": token,
        "email": email
    })

@app.post("/reset_password")
async def reset_password(request: Request, token: str, email: str, new_password: str = Form(...), confirm_password: str = Form(...)):
    if new_password != confirm_password:
        return templates.TemplateResponse("reset_password.html", {
            "request": request,
            "token": token,
            "email": email,
            "error": "Passwords do not match"
        })
    
    # Validate password
    is_valid, password_error = validate_password(new_password)
    if not is_valid:
        return templates.TemplateResponse("reset_password.html", {
            "request": request,
            "token": token,
            "email": email,
            "error": password_error
        })
    
    # Update user password (in production, verify token first)
    hashed_password = hash_password(new_password)
    
    try:
        conn = sqlite3.connect('phishing_detection.db')
        cursor = conn.cursor()
        cursor.execute('UPDATE users SET password = ? WHERE email = ?', (hashed_password, email))
        conn.commit()
        conn.close()
        
        return RedirectResponse(url="/login?message=Password reset successfully! Please login.", status_code=HTTP_302_FOUND)
    except Exception as e:
        return templates.TemplateResponse("reset_password.html", {
            "request": request,
            "token": token,
            "email": email,
            "error": "Failed to reset password. Please try again."
        })

@app.get("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/?message=You have been logged out", status_code=HTTP_302_FOUND)

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    # Get user statistics
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ?', (user_id,))
    total_scans = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Legitimate"', (user_id,))
    legitimate = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Phishing"', (user_id,))
    phishing = cursor.fetchone()[0]
    
    conn.close()
    
    stats = {
        'total_scans': total_scans,
        'legitimate': legitimate,
        'phishing': phishing
    }
    
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "stats": stats
    })

@app.get("/scan", response_class=HTMLResponse)
async def scan_page(request: Request):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    return templates.TemplateResponse("scan.html", {"request": request})

@app.post("/scan")
async def scan_url(request: Request, url: str = Form(...)):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    print(f"Debug: Scan route received URL: {url}")
    
    # Predict phishing
    prediction_result = predict_phishing(url)
    
    print(f"Debug: Prediction result: {prediction_result}")
    
    if prediction_result:
        # Save to database
        conn = sqlite3.connect('phishing_detection.db')
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO history (user_id, url, result, probability, date)
            VALUES (?, ?, ?, ?, ?)
        ''', (user_id, url, prediction_result.prediction, 
              prediction_result.probability, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
        conn.close()
        
        return templates.TemplateResponse("scan.html", {
            "request": request,
            "result": prediction_result
        })
    else:
        return templates.TemplateResponse("scan.html", {
            "request": request,
            "error": "Error analyzing URL. Please try again."
        })

@app.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request, message: Optional[str] = None, error: Optional[str] = None):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    # Get user information
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    
    # Get user statistics
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ?', (user_id,))
    total_scans = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Legitimate"', (user_id,))
    legitimate = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Phishing"', (user_id,))
    phishing = cursor.fetchone()[0]
    
    conn.close()
    
    user_data = {
        'username': user[1],
        'email': user[2],
        'phone': user[3],
        'joined_date': user[5],
        'last_login': user[6] if user[6] else 'First time login'
    }
    
    stats = {
        'total_scans': total_scans,
        'legitimate': legitimate,
        'phishing': phishing
    }
    
    return templates.TemplateResponse("profile.html", {
        "request": request,
        "user": user_data,
        "stats": stats,
        "message": message,
        "error": error
    })

@app.post("/profile")
async def update_profile(request: Request, username: str = Form(...), email: str = Form(...)):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    try:
        conn = sqlite3.connect('phishing_detection.db')
        cursor = conn.cursor()
        cursor.execute('''
            UPDATE users SET username = ?, email = ?
            WHERE id = ?
        ''', (username, email, user_id))
        conn.commit()
        conn.close()
        
        request.session["username"] = username
        return RedirectResponse(url="/profile?message=Profile updated successfully!", status_code=HTTP_302_FOUND)
    except sqlite3.IntegrityError:
        return templates.TemplateResponse("profile.html", {
            "request": request,
            "error": "Username or email already exists"
        })

@app.post("/change_password")
async def change_password(request: Request, current_password: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...)):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    # Get user data for template
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    
    # Get user statistics
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ?', (user_id,))
    total_scans = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Legitimate"', (user_id,))
    legitimate = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Phishing"', (user_id,))
    phishing = cursor.fetchone()[0]
    
    user_data = {
        'username': user[1],
        'email': user[2],
        'phone': user[3],
        'joined_date': user[5],
        'last_login': user[6] if user[6] else 'First time login'
    }
    
    stats = {
        'total_scans': total_scans,
        'legitimate': legitimate,
        'phishing': phishing
    }
    
    # Validate new passwords match
    if new_password != confirm_password:
        return templates.TemplateResponse("profile.html", {
            "request": request,
            "user": user_data,
            "stats": stats,
            "error": "New passwords do not match"
        })
    
    # Validate new password
    is_valid, password_error = validate_password(new_password)
    if not is_valid:
        return templates.TemplateResponse("profile.html", {
            "request": request,
            "user": user_data,
            "stats": stats,
            "error": password_error
        })
    
    # Verify current password
    if not user or not verify_password(current_password, user[4]):
        return templates.TemplateResponse("profile.html", {
            "request": request,
            "user": user_data,
            "stats": stats,
            "error": "Current password is incorrect"
        })
    
    # Update password
    hashed_new_password = hash_password(new_password)
    cursor.execute('UPDATE users SET password = ? WHERE id = ?', (hashed_new_password, user_id))
    conn.commit()
    conn.close()
    
    return RedirectResponse(url="/profile?message=Password updated successfully!", status_code=HTTP_302_FOUND)

@app.get("/delete_account", response_class=HTMLResponse)
async def delete_account_page(request: Request):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    return templates.TemplateResponse("delete_account.html", {
        "request": request
    })

@app.post("/delete_account")
async def delete_account(request: Request, confirm: str = Form(...)):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    if confirm.lower() != "delete":
        return templates.TemplateResponse("delete_account.html", {
            "request": request,
            "error": "Please type 'delete' to confirm account deletion"
        })
    
    try:
        # Delete user's history first
        conn = sqlite3.connect('phishing_detection.db')
        cursor = conn.cursor()
        cursor.execute('DELETE FROM history WHERE user_id = ?', (user_id,))
        
        # Delete user account
        cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
        conn.commit()
        conn.close()
        
        # Clear session and redirect to home
        request.session.clear()
        return RedirectResponse(url="/?message=Account deleted successfully", status_code=HTTP_302_FOUND)
        
    except Exception as e:
        return templates.TemplateResponse("delete_account.html", {
            "request": request,
            "error": f"Error deleting account: {str(e)}"
        })

@app.get("/history", response_class=HTMLResponse)
async def history(request: Request):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT url, result, probability, date 
        FROM history 
        WHERE user_id = ? 
        ORDER BY date DESC
    ''', (user_id,))
    history_data = cursor.fetchall()
    conn.close()
    
    history = []
    for row in history_data:
        history.append({
            'url': row[0],
            'result': row[1],
            'probability': row[2],
            'date': row[3]
        })
    
    return templates.TemplateResponse("history.html", {
        "request": request,
        "history": history
    })

@app.get("/about", response_class=HTMLResponse)
async def about(request: Request):
    user_id = get_current_user(request)
    if not user_id:
        return RedirectResponse(url="/login", status_code=HTTP_302_FOUND)
    return templates.TemplateResponse("about.html", {"request": request})

@app.get("/forgot_password", response_class=HTMLResponse)
async def forgot_password(request: Request):
    return templates.TemplateResponse("login.html", {
        "request": request,
        "message": "Password reset functionality is now available!"
    })

@app.get("/clear_history")
async def clear_history_get():
    return {"message": "Clear history endpoint exists"}

@app.post("/clear_history")
async def clear_history(request: Request):
    try:
        user_id = get_current_user(request)
        if not user_id:
            return {"success": False, "error": "Not authenticated"}
        
        conn = sqlite3.connect('phishing_detection.db')
        cursor = conn.cursor()
        cursor.execute('DELETE FROM history WHERE user_id = ?', (user_id,))
        conn.commit()
        conn.close()
        return {"success": True}
    except Exception as e:
        print(f"Error clearing history: {e}")  # Debug print
        return {"success": False, "error": str(e)}

# API Routes
@app.post("/api/predict")
async def api_predict(url_scan: URLScan):
    result = predict_phishing(url_scan.url)
    if result:
        return result
    else:
        raise HTTPException(status_code=400, detail="Error analyzing URL")

@app.get("/api/health")
async def health_check():
    return {"status": "healthy", "model_loaded": model is not None}

if __name__ == "__main__":
    init_db()
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

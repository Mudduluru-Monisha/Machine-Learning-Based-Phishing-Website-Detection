from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import pickle
import re
import urllib.parse
from datetime import datetime
import whois
import socket

app = Flask(__name__)
app.secret_key = 'your_secret_key_here_change_in_production'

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
            phone TEXT NOT NULL,
            password TEXT NOT NULL,
            joined_date TEXT NOT NULL
        )
    ''')
    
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
except FileNotFoundError:
    print("Warning: phishing_model.pkl not found. ML functionality will not work.")
    model = None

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
        
        # Domain age (simplified - in production, you'd want better error handling)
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
        
        return {
            'url_length': url_length,
            'num_dots': num_dots,
            'num_hyphens': num_hyphens,
            'num_slashes': num_slashes,
            'num_digits': num_digits,
            'has_at': has_at,
            'has_https': has_https,
            'has_ip': has_ip,
            'num_subdomains': num_subdomains,
            'domain_age': domain_age
        }
    except Exception as e:
        print(f"Error extracting features: {e}")
        return None

# Predict phishing
def predict_phishing(url):
    if model is None:
        return None
    
    features = extract_features(url)
    if features is None:
        return None
    
    # Prepare features for model (order must match training)
    feature_vector = [
        features['url_length'],
        features['num_dots'],
        features['num_hyphens'],
        features['num_slashes'],
        features['num_digits'],
        features['has_at'],
        features['has_https'],
        features['has_ip'],
        features['num_subdomains']
    ]
    
    try:
        prediction = model.predict([feature_vector])[0]
        probability = model.predict_proba([feature_vector])[0]
        
        if prediction == 1:
            result = "Phishing"
            prob = round(probability[1] * 100, 1)
        else:
            result = "Legitimate"
            prob = round(probability[0] * 100, 1)
        
        return {
            'prediction': result,
            'probability': prob,
            'features': features
        }
    except Exception as e:
        print(f"Error predicting: {e}")
        return None

# Routes
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        phone = request.form['phone']
        password = request.form['password']
        confirm_password = request.form['confirm_password']
        
        if password != confirm_password:
            flash('Passwords do not match', 'danger')
            return render_template('signup.html')
        
        hashed_password = generate_password_hash(password)
        joined_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        try:
            conn = sqlite3.connect('phishing_detection.db')
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO users (username, email, phone, password, joined_date)
                VALUES (?, ?, ?, ?, ?)
            ''', (username, email, phone, hashed_password, joined_date))
            conn.commit()
            conn.close()
            
            flash('Account created successfully! Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists', 'danger')
            return render_template('signup.html')
    
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = sqlite3.connect('phishing_detection.db')
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ? OR email = ?', (username, username))
        user = cursor.fetchone()
        conn.close()
        
        if user and check_password_hash(user[4], password):
            session['user_id'] = user[0]
            session['username'] = user[1]
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'danger')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out', 'success')
    return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Get user statistics
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ?', (session['user_id'],))
    total_scans = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Legitimate"', (session['user_id'],))
    legitimate = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Phishing"', (session['user_id'],))
    phishing = cursor.fetchone()[0]
    
    conn.close()
    
    stats = {
        'total_scans': total_scans,
        'legitimate': legitimate,
        'phishing': phishing
    }
    
    return render_template('dashboard.html', stats=stats)

@app.route('/scan', methods=['GET', 'POST'])
def scan_url():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    result = None
    
    if request.method == 'POST':
        url = request.form['url']
        
        # Predict phishing
        prediction_result = predict_phishing(url)
        
        if prediction_result:
            # Save to database
            conn = sqlite3.connect('phishing_detection.db')
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO history (user_id, url, result, probability, date)
                VALUES (?, ?, ?, ?, ?)
            ''', (session['user_id'], url, prediction_result['prediction'], 
                  prediction_result['probability'], datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
            conn.commit()
            conn.close()
            
            result = prediction_result
        else:
            flash('Error analyzing URL. Please try again.', 'danger')
    
    return render_template('scan.html', result=result)

@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        phone = request.form['phone']
        
        try:
            conn = sqlite3.connect('phishing_detection.db')
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE users SET username = ?, email = ?, phone = ?
                WHERE id = ?
            ''', (username, email, phone, session['user_id']))
            conn.commit()
            conn.close()
            
            session['username'] = username
            flash('Profile updated successfully!', 'success')
        except sqlite3.IntegrityError:
            flash('Username or email already exists', 'danger')
    
    # Get user information
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
    user = cursor.fetchone()
    
    # Get user statistics
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ?', (session['user_id'],))
    total_scans = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Legitimate"', (session['user_id'],))
    legitimate = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM history WHERE user_id = ? AND result = "Phishing"', (session['user_id'],))
    phishing = cursor.fetchone()[0]
    
    conn.close()
    
    user_data = {
        'username': user[1],
        'email': user[2],
        'phone': user[3],
        'joined_date': user[5]
    }
    
    stats = {
        'total_scans': total_scans,
        'legitimate': legitimate,
        'phishing': phishing
    }
    
    return render_template('profile.html', user=user_data, stats=stats)

@app.route('/history')
def history():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    conn = sqlite3.connect('phishing_detection.db')
    cursor = conn.cursor()
    cursor.execute('''
        SELECT url, result, probability, date 
        FROM history 
        WHERE user_id = ? 
        ORDER BY date DESC
    ''', (session['user_id'],))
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
    
    return render_template('history.html', history=history)

@app.route('/about')
def about():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('about.html')

@app.route('/forgot_password')
def forgot_password():
    # Placeholder for forgot password functionality
    flash('Password reset functionality coming soon!', 'info')
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True, host='0.0.0.0', port=5000)

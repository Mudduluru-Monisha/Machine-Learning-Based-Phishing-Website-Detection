# Phishing Website Detection System

A complete Machine Learning-based phishing website detection system built with FastAPI, featuring user authentication, URL scanning, and comprehensive analysis.

## Features

- **User Authentication**: Secure signup/login system with session management
- **URL Scanning**: Real-time phishing detection using ML models
- **Feature Analysis**: Detailed breakdown of URL characteristics
- **Scan History**: Track and review previous scans
- **Modern UI**: Clean, responsive interface with gradient backgrounds
- **API Endpoints**: RESTful API for integration
- **SQLite Database**: Lightweight, serverless database for user data

## Technology Stack

- **Backend**: FastAPI (Python web framework)
- **Frontend**: HTML5, CSS3, JavaScript with modern design
- **Machine Learning**: Scikit-learn Random Forest model
- **Database**: SQLite
- **Authentication**: Session-based with secure password hashing
- **API Documentation**: Automatic Swagger/OpenAPI docs

## Project Structure

```
phishing-website-detection/
├── main.py                 # FastAPI application
├── requirements.txt        # Python dependencies
├── phishing_model.pkl      # Trained ML model
├── phishing_site_urls.csv # Dataset
├── phishing_detection.db   # SQLite database (auto-created)
├── static/
│   ├── css/
│   │   └── style.css      # Styling
│   ├── js/                 # JavaScript files
│   └── images/            # Image assets
└── templates/
    ├── index.html          # Landing page
    ├── login.html          # Login page
    ├── signup.html         # Signup page
    ├── dashboard.html      # User dashboard
    ├── scan.html           # URL scanning page
    ├── profile.html        # User profile
    ├── history.html        # Scan history
    └── about.html          # About page
```

## Installation (Windows)

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Setup Instructions

1. **Clone or download the project** to your desired location

2. **Open Command Prompt** or PowerShell and navigate to the project directory:
   ```cmd
   cd "c:\Users\Administrator\Desktop\Phishing website detection url"
   ```

3. **Create a virtual environment** (recommended):
   ```cmd
   python -m venv venv
   ```

4. **Activate the virtual environment**:
   ```cmd
   venv\Scripts\activate
   ```

5. **Install dependencies**:
   ```cmd
   pip install -r requirements.txt
   ```

6. **Run the application**:
   ```cmd
   python main.py
   ```

7. **Access the application**:
   - Open your web browser
   - Go to `http://localhost:8000`
   - The API documentation is available at `http://localhost:8000/docs`

## Usage

### Web Interface

1. **Getting Started**:
   - Visit the homepage and click "Get Started"
   - Create a new account or login

2. **Scanning URLs**:
   - From the dashboard, enter a URL in the "Check Website URL" field
   - Click "Scan Now" to analyze the URL
   - View detailed results with probability scores and feature analysis

3. **Managing Profile**:
   - Update your information in the Profile section
   - View your scanning statistics

4. **Viewing History**:
   - Access all your previous scans in the History section
   - Results are filtered by user for privacy

### API Usage

The system also provides RESTful API endpoints:

- `POST /api/predict` - Predict phishing for a URL
- `GET /api/health` - Health check endpoint

Example API usage:
```bash
curl -X POST "http://localhost:8000/api/predict" \
     -H "Content-Type: application/json" \
     -d '{"url": "https://example.com"}'
```

## ML Model Features

The system extracts and analyzes 9 key features from URLs:

1. **URL Length**: Total character count
2. **Number of Dots**: '.' character frequency
3. **Number of Hyphens**: '-' character frequency  
4. **Number of Slashes**: '/' character frequency
5. **Number of Digits**: Numeric character count
6. **Has @ Symbol**: Presence of '@' character
7. **Has HTTPS**: Uses HTTPS protocol
8. **Has IP Address**: Contains IP address instead of domain
9. **Number of Subdomains**: Subdomain count
10. **Domain Age**: Age of the domain registration

## Security Features

- **Password Hashing**: Secure SHA-256 hashing for passwords
- **Session Management**: Secure session-based authentication
- **Input Validation**: Form validation and sanitization
- **SQL Injection Protection**: Parameterized queries
- **XSS Protection**: Template auto-escaping

## Development

### Running in Development Mode

For development with auto-reload:
```cmd
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

### Database Schema

The SQLite database contains two tables:

**Users Table**:
- id (INTEGER PRIMARY KEY)
- username (TEXT UNIQUE)
- email (TEXT UNIQUE) 
- phone (TEXT)
- password (TEXT - hashed)
- joined_date (TEXT)

**History Table**:
- id (INTEGER PRIMARY KEY)
- user_id (INTEGER - foreign key)
- url (TEXT)
- result (TEXT - 'Legitimate' or 'Phishing')
- probability (REAL)
- date (TEXT)

## Troubleshooting

### Common Issues

1. **Port already in use**:
   - Change the port in the run command: `--port 8001`

2. **Module not found errors**:
   - Ensure virtual environment is activated
   - Run `pip install -r requirements.txt` again

3. **Model loading errors**:
   - Ensure `phishing_model.pkl` exists in the project directory
   - Check that the model file is not corrupted

4. **Database errors**:
   - The database is auto-created on first run
   - Ensure write permissions in the project directory

### Performance Tips

- Use SSD storage for better database performance
- Consider PostgreSQL for production deployments
- Implement caching for frequently accessed URLs
- Use Redis for session storage in production

## Production Deployment

For production deployment, consider:

1. **Use a production WSGI server**:
   ```cmd
   gunicorn main:app -w 4 -k uvicorn.workers.UvicornWorker
   ```

2. **Environment variables** for sensitive data
3. **HTTPS/SSL certificate** for secure connections
4. **Reverse proxy** (Nginx/Apache) for load balancing
5. **Regular database backups**

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is for educational purposes. Please ensure compliance with applicable laws and regulations when deploying in production.

## Support

For issues and questions:
1. Check the troubleshooting section
2. Review the API documentation at `/docs`
3. Check the browser console for frontend errors
4. Verify the terminal output for backend errors

---

**Note**: This system is designed for educational and demonstration purposes. Always verify URLs through multiple sources before making security decisions.

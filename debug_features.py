#!/usr/bin/env python3

import urllib.parse
import re
from datetime import datetime
import whois

def extract_features_debug(url):
    print(f"Analyzing URL: {url}")
    print("=" * 50)
    
    try:
        parsed = urllib.parse.urlparse(url)
        print(f"Parsed URL: {parsed}")
        print(f"Netloc: {parsed.netloc}")
        print(f"Scheme: {parsed.scheme}")
        
        # URL length
        url_length = len(url)
        print(f"URL length: {url_length}")
        
        # Count dots
        num_dots = url.count('.')
        print(f"Number of dots: {num_dots}")
        
        # Count hyphens
        num_hyphens = url.count('-')
        print(f"Number of hyphens: {num_hyphens}")
        
        # Count slashes
        num_slashes = url.count('/')
        print(f"Number of slashes: {num_slashes}")
        
        # Count digits
        num_digits = sum(c.isdigit() for c in url)
        print(f"Number of digits: {num_digits}")
        
        # Has @ symbol
        has_at = 1 if '@' in url else 0
        print(f"Has @ symbol: {has_at}")
        
        # Has HTTPS
        has_https = 1 if parsed.scheme == 'https' else 0
        print(f"Has HTTPS: {has_https}")
        
        # Has IP address
        has_ip = 1 if re.match(r'http[s]?://(?:\d{1,3}\.){3}\d{1,3}', url) else 0
        print(f"Has IP address: {has_ip}")
        
        # Number of subdomains
        domain_parts = parsed.netloc.split('.')
        num_subdomains = max(0, len(domain_parts) - 2)  # Subtract 2 for main domain and TLD
        print(f"Domain parts: {domain_parts}")
        print(f"Number of subdomains: {num_subdomains}")
        
        # Feature vector (order must match training)
        feature_vector = [
            url_length,
            num_dots,
            num_hyphens,
            num_slashes,
            num_digits,
            has_at,
            has_https,
            has_ip,
            num_subdomains
        ]
        
        print(f"Feature vector: {feature_vector}")
        print("=" * 50)
        
        return feature_vector
        
    except Exception as e:
        print(f"Error extracting features: {e}")
        return None

if __name__ == "__main__":
    # Test URLs
    test_urls = [
        "https://www.youtube.com/",
        "https://youtube.com/",
        "https://google.com/",
        "https://github.com/",
        "https://www.facebook.com/"
    ]
    
    for url in test_urls:
        extract_features_debug(url)
        print("\n")

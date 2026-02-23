#!/usr/bin/env python3

import pickle
import numpy as np

def test_model_predictions():
    print("Testing ML Model Predictions")
    print("=" * 50)
    
    try:
        # Load the model
        with open('phishing_model.pkl', 'rb') as file:
            model = pickle.load(file)
        print("Model loaded successfully")
        print(f"Model type: {type(model)}")
        print(f"Model classes: {model.classes_}")
        print("=" * 50)
        
        # Test feature vectors from our debug output
        test_cases = [
            {
                'url': 'https://www.youtube.com/',
                'features': [24, 2, 0, 3, 0, 0, 1, 0, 1],
                'expected': 'Legitimate'
            },
            {
                'url': 'https://youtube.com/',
                'features': [20, 1, 0, 3, 0, 0, 1, 0, 0],
                'expected': 'Legitimate'
            },
            {
                'url': 'https://google.com/',
                'features': [19, 1, 0, 3, 0, 0, 1, 0, 0],
                'expected': 'Legitimate'
            },
            {
                'url': 'https://github.com/',
                'features': [19, 1, 0, 3, 0, 0, 1, 0, 0],
                'expected': 'Legitimate'
            },
            {
                'url': 'https://www.facebook.com/',
                'features': [25, 2, 0, 3, 0, 0, 1, 0, 1],
                'expected': 'Legitimate'
            }
        ]
        
        for test_case in test_cases:
            url = test_case['url']
            features = test_case['features']
            expected = test_case['expected']
            
            print(f"Testing: {url}")
            print(f"Features: {features}")
            
            # Make prediction
            prediction = model.predict([features])[0]
            probability = model.predict_proba([features])[0]
            
            if prediction == 1:
                result = "Phishing"
                prob = round(probability[1] * 100, 1)
            else:
                result = "Legitimate"
                prob = round(probability[0] * 100, 1)
            
            print(f"Predicted: {result} ({prob}% confidence)")
            print(f"Expected: {expected}")
            print(f"Correct: {'✓' if result == expected else '✗'}")
            print(f"Probabilities: Legitimate={round(probability[0]*100, 1)}%, Phishing={round(probability[1]*100, 1)}%")
            print("-" * 30)
        
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_model_predictions()

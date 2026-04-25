"""
ML Pipeline for DefenderAI
Trains a RandomForestClassifier on synthetic traffic data.
"""

import os
import json
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")

def generate_synthetic_data(num_samples=5000):
    X = []
    y = []
    
    for _ in range(num_samples):
        # Determine class
        label_val = np.random.choice(["normal", "suspicious", "brute_force", "ddos", "slow_attack"], p=[0.5, 0.15, 0.15, 0.1, 0.1])
        
        if label_val == "normal":
            req_cnt = np.random.randint(1, 15)
            burst = np.random.uniform(0.1, 3.0)
            variance = np.random.uniform(0.5, 5.0)
            repeat_ratio = np.random.uniform(0.1, 0.4)
            
        elif label_val == "suspicious":
            req_cnt = np.random.randint(10, 25)
            burst = np.random.uniform(3.0, 6.0)
            variance = np.random.uniform(0.2, 1.5)
            repeat_ratio = np.random.uniform(0.3, 0.6)
            
        elif label_val == "brute_force":
            req_cnt = np.random.randint(20, 60)
            burst = np.random.uniform(5.0, 15.0)
            variance = np.random.uniform(0.01, 0.5) # Low variance, consistent hammering
            repeat_ratio = np.random.uniform(0.8, 1.0) # Hitting /login repeatedly
            
        elif label_val == "ddos":
            req_cnt = np.random.randint(50, 200)
            burst = np.random.uniform(15.0, 50.0)
            variance = np.random.uniform(0.0, 0.3)
            repeat_ratio = np.random.uniform(0.2, 0.9)
            
        elif label_val == "slow_attack":
            req_cnt = np.random.randint(30, 80)
            burst = np.random.uniform(0.5, 2.0) # Low burst
            variance = np.random.uniform(0.01, 0.1) # Extremely consistent timing
            repeat_ratio = np.random.uniform(0.7, 1.0) # Hitting same endpoints slowly
            
        X.append([req_cnt, burst, variance, repeat_ratio])
        y.append(label_val)
        
    return np.array(X), np.array(y)

def train_model():
    print("Generating synthetic data...")
    X, y = generate_synthetic_data(10000)
    
    # Load any existing feedback
    feedback_path = os.path.join(os.path.dirname(__file__), "feedback.json")
    if os.path.exists(feedback_path):
        with open(feedback_path, "r") as f:
            try:
                feedbacks = json.load(f)
                for fb in feedbacks:
                    X.append(fb["features"])
                    y.append(fb["label"])
            except:
                pass
                
    X = np.array(X)
    y = np.array(y)
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("Training Random Forest...")
    clf = RandomForestClassifier(n_estimators=100, random_state=42, class_weight="balanced")
    clf.fit(X_train, y_train)
    
    y_pred = clf.predict(X_test)
    print("Classification Report:")
    print(classification_report(y_test, y_pred))
    
    print(f"Saving model to {MODEL_PATH}")
    joblib.dump(clf, MODEL_PATH)

if __name__ == "__main__":
    train_model()

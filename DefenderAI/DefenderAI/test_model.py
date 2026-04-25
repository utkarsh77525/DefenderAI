import joblib
import numpy as np
model = joblib.load('backend/ml/model.pkl')
for br in [1, 2, 3, 4]:
    X = np.array([[br, br, 0.0, 1.0]])
    pred = model.predict(X)[0]
    prob = float(np.max(model.predict_proba(X)[0]))
    print(f"BR={br} => {pred} ({prob:.2f})")

import joblib
import os

MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "model.pkl")
model = joblib.load(MODEL_PATH)

def ml_predict(features):
    prediction = model.predict([features])[0]
    confidence = model.predict_proba([features])[0][prediction]

    return {
        "prediction": int(prediction),
        "confidence": round(confidence * 100, 2)
    }

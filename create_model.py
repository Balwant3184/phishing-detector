from sklearn.ensemble import RandomForestClassifier
import joblib

# Training data (features)
X = [
    [1, 1, 5000, 0],   # secure
    [1, 1, 3000, 1],   # secure
    [0, 0, 15, 4],     # phishing
    [1, 0, 40, 3],     # phishing
    [0, 0, 5, 6]       # phishing
]

# Labels
y = [0, 0, 1, 1, 1]

model = RandomForestClassifier()
model.fit(X, y)

joblib.dump(model, "model.pkl")
print("✅ ML model trained & saved")

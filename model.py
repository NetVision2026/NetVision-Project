"""Isolation Forest detection, severity classification and evaluation."""
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

FEATURES = ["Duration", "Packets", "Bytes", "Connections"]
REQUIRED = FEATURES + ["Protocol"]

def validate(df: pd.DataFrame):
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise ValueError(f"Missing columns: {', '.join(missing)}")
    for c in FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df = df.dropna(subset=FEATURES)
    if len(df) < 10:
        raise ValueError("Dataset needs at least 10 valid rows.")
    if (df[FEATURES] < 0).any().any():
        raise ValueError("Numeric columns cannot be negative.")
    df["Protocol"] = df["Protocol"].astype(str).str.upper()
    for c in ("Source_IP", "Destination_IP"):
        if c not in df.columns:
            df[c] = "unknown"
    return df.reset_index(drop=True)

def severity(score, pred):
    if pred == 0: return "None"
    if score >= 0.70: return "High"
    if score >= 0.62: return "Medium"
    return "Low"

def detect(df: pd.DataFrame, contamination=0.08):
    df = validate(df.copy())
    X = np.log1p(df[FEATURES])
    model = IsolationForest(n_estimators=100, contamination=contamination, random_state=42).fit(X)
    df["Score"] = (-model.score_samples(X)).round(3)          # higher = more anomalous (0..1)
    df["Prediction"] = np.where(model.predict(X) == -1, "Anomaly", "Normal")
    df["Severity"] = [severity(s, int(p == "Anomaly")) for s, p in zip(df["Score"], df["Prediction"])]
    return df

def evaluate(df):
    if "Label" not in df.columns:
        return None
    y, p = df["Label"].astype(int), (df["Prediction"] == "Anomaly").astype(int)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return dict(accuracy=accuracy_score(y, p), precision=precision_score(y, p, zero_division=0),
                recall=recall_score(y, p, zero_division=0), f1=f1_score(y, p, zero_division=0),
                tp=int(tp), fp=int(fp), tn=int(tn), fn=int(fn))

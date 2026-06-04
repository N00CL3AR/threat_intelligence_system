import os
from datetime import datetime

import pandas as pd
import joblib

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

from analyzer import classify_threat



MODEL_DIR = "models"
MODEL_PATH = os.path.join(MODEL_DIR, "threat_classifier.joblib")

DATA_DIR = "data"
TRAIN_DATA_PATH = os.path.join(DATA_DIR, "ml_dataset.csv")

def ensure_dirs():
    os.makedirs(MODEL_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)

def load_training_dataset():
    df = pd.read_csv(TRAIN_DATA_PATH)

    df = df.dropna(subset=["text", "label"])
    df["text"] = df["text"].astype(str)
    df["label"] = df["label"].astype(str)

    return df

def train_model(force=False):

    ensure_dirs()

    if os.path.exists(MODEL_PATH) and not force:
        return {
            "status": "exists",
            "message": "Модель уже обучена",
            "model_path": MODEL_PATH
        }

    df = load_training_dataset()

    x = df["text"]
    y = df["label"]

    pipeline = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    min_df=1,
                    max_features=7000
                )
            ),
            (
                "classifier",
                LinearSVC(C=1.8, class_weight="balanced", max_iter=12000)
            )
        ]
    )

    report = None
    accuracy = None

    try:
        x_train, x_test, y_train, y_test = train_test_split(
            x,
            y,
            test_size=0.3,
            random_state=42,
            stratify=y
        )

        pipeline.fit(x_train, y_train)

        y_pred = pipeline.predict(x_test)

        accuracy = accuracy_score(y_test, y_pred)
        report = classification_report(
            y_test,
            y_pred,
            zero_division=0,
            output_dict=True
        )

        pipeline.fit(x, y)

    except Exception:
        pipeline.fit(x, y)

    model_package = {
        "pipeline": pipeline,
        "labels": sorted(df["label"].unique().tolist()),
        "trained_at": datetime.utcnow().isoformat(),
        "training_rows": len(df),
        "accuracy": accuracy,
        "report": report
    }

    joblib.dump(model_package, MODEL_PATH)

    return {
        "status": "trained",
        "message": "Модель успешно обучена",
        "model_path": MODEL_PATH,
        "training_rows": len(df),
        "accuracy": accuracy,
        "report": report
    }


def load_model():

    if not os.path.exists(MODEL_PATH):
        train_model(force=True)

    return joblib.load(MODEL_PATH)


def predict_threat_ml(text):

    if not text:
        return "unknown", 0.0

    model_package = load_model()
    pipeline = model_package["pipeline"]

    predicted_label = pipeline.predict([text])[0]

    confidence = 0.5

    if hasattr(pipeline.named_steps["classifier"], "predict_proba"):
        probabilities = pipeline.predict_proba([text])[0]
        confidence = float(max(probabilities))

    return predicted_label, confidence


def hybrid_classify(text, ml_threshold=0.45):

    rule_type, rule_score = classify_threat(text)
    ml_type, ml_confidence = predict_threat_ml(text)

    # оба метода дали одинаковый результат
    if rule_type == ml_type and rule_type != "unknown":
        boosted_confidence = min(1.0, ml_confidence + 0.15)
        classification_score = max(rule_score, int(round(boosted_confidence * 5)))

        return rule_type, classification_score, boosted_confidence, "hybrid"

    # ML достаточно уверен
    if ml_confidence >= ml_threshold:
        classification_score = int(round(ml_confidence * 5))
        return ml_type, classification_score, ml_confidence, "ml"

    # ML не уверен, но правила сработали
    if rule_type != "unknown":
        classification_score = max(rule_score, 1)
        return rule_type, classification_score, ml_confidence, "rules"

    # ничего не помогло
    return "unknown", 0, ml_confidence, "unknown"
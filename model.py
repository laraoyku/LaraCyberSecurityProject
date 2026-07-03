import os
import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)
from feature_extractor import build_feature_matrix, extract_numeric_features

MODEL_PATH = os.path.join(os.path.dirname(__file__), "models", "phishing_detector.pkl")


class PhishingDetector:
    def __init__(self):
        self.vectorizer = TfidfVectorizer(
            max_features=1000,
            ngram_range=(1, 2),
            stop_words="english",
            sublinear_tf=True,
        )
        self.classifier = RandomForestClassifier(
            n_estimators=200,
            max_depth=25,
            min_samples_split=2,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1,
        )
        self.is_trained = False

    def train(self, texts, labels, test_size=0.2):
        X = build_feature_matrix(texts, self.vectorizer, fit=True)
        y = np.array(labels)

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )

        self.classifier.fit(X_train, y_train)
        self.is_trained = True

        y_pred = self.classifier.predict(X_test)
        metrics = self._compute_metrics(y_test, y_pred)

        cv_scores = cross_val_score(self.classifier, X, y, cv=5, scoring="accuracy")
        metrics["cross_validation_accuracy"] = round(float(cv_scores.mean()), 4)
        metrics["cross_validation_std"] = round(float(cv_scores.std()), 4)

        return metrics

    def predict(self, raw_text):
        if not self.is_trained:
            raise RuntimeError("Model is not trained. Run: python main.py train")

        X = build_feature_matrix([raw_text], self.vectorizer, fit=False)
        label = int(self.classifier.predict(X)[0])
        probabilities = self.classifier.predict_proba(X)[0]
        confidence = float(probabilities[label])

        num_features = extract_numeric_features(raw_text)
        feature_dict = {
            "url_count": int(num_features[0]),
            "has_ip_url": bool(num_features[1]),
            "has_http_only_url": bool(num_features[2]),
            "has_suspicious_tld": bool(num_features[3]),
            "urgency_phrases": int(num_features[4]),
            "phishing_phrases": int(num_features[5]),
            "money_phrases": int(num_features[6]),
            "has_generic_greeting": bool(num_features[7]),
            "exclamation_marks": int(num_features[8]),
            "question_marks": int(num_features[9]),
            "digit_count": int(num_features[10]),
            "text_length": int(num_features[11]),
            "word_count": int(num_features[12]),
            "caps_ratio": round(float(num_features[13]), 3),
        }

        return label, confidence, feature_dict

    def _compute_metrics(self, y_true, y_pred):
        return {
            "accuracy": round(accuracy_score(y_true, y_pred), 4),
            "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
            "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
            "f1_score": round(f1_score(y_true, y_pred, zero_division=0), 4),
            "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
            "classification_report": classification_report(
                y_true,
                y_pred,
                target_names=["Legitimate", "Phishing"],
                zero_division=0,
            ),
        }

    def save(self):
        os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
        joblib.dump(
            {
                "vectorizer": self.vectorizer,
                "classifier": self.classifier,
                "is_trained": self.is_trained,
            },
            MODEL_PATH,
        )

    def load(self):
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError("No trained model found. Run: python main.py train")
        data = joblib.load(MODEL_PATH)
        self.vectorizer = data["vectorizer"]
        self.classifier = data["classifier"]
        self.is_trained = data["is_trained"]

    @staticmethod
    def model_exists():
        return os.path.exists(MODEL_PATH)

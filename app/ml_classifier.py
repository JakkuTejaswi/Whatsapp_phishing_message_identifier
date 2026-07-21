import os
import joblib
import logging

logger = logging.getLogger("phishing_bot.ml_classifier")

# Determine paths relative to this file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VEC_PATH = os.path.join(BASE_DIR, "ml", "tfidf_vectorizer.pkl")
MODEL_PATH = os.path.join(BASE_DIR, "ml", "lr_model.pkl")

vectorizer = None
classifier = None
model_loaded = False

try:
    if os.path.exists(VEC_PATH) and os.path.exists(MODEL_PATH):
        logger.info(f"Loading TF-IDF Vectorizer from {VEC_PATH}...")
        vectorizer = joblib.load(VEC_PATH)
        logger.info(f"Loading Logistic Regression model from {MODEL_PATH}...")
        classifier = joblib.load(MODEL_PATH)
        model_loaded = True
        logger.info("Successfully loaded ML models.")
    else:
        logger.warning(f"ML model files not found: {VEC_PATH} or {MODEL_PATH}. Run training script first.")
except Exception as e:
    logger.error(f"Error loading ML models: {e}", exc_info=True)
    vectorizer = None
    classifier = None
    model_loaded = False

def predict_ml(text: str) -> float:
    """
    Get the probability that the message is phishing using the ML model.
    Returns:
        float: probability between 0.0 and 1.0 (or 0.0 if model fails to load)
    """
    if not model_loaded or vectorizer is None or classifier is None:
        return 0.0
    try:
        vec_text = vectorizer.transform([text])
        # predict_proba returns list of probabilities [prob_class_0, prob_class_1]
        probs = classifier.predict_proba(vec_text)[0]
        return float(probs[1])
    except Exception as e:
        logger.error(f"Error predicting with ML model: {e}", exc_info=True)
        return 0.0

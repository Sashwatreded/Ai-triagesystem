"""ML-based threat detection models."""
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import joblib
import os
from typing import Dict, List, Tuple, Any
from backend.config import Config
from backend.utils.logger import setup_logger

logger = setup_logger(__name__)

class ThreatDetector:
    """ML models for threat detection and scoring."""
    
    def __init__(self):
        self.rf_model = None
        self.iso_model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self.load_models()
    
    def load_models(self):
        """Load pre-trained models if available."""
        rf_path = os.path.join(Config.MODEL_PATH, Config.RANDOM_FOREST_MODEL)
        iso_path = os.path.join(Config.MODEL_PATH, Config.ISOLATION_FOREST_MODEL)
        
        if os.path.exists(rf_path):
            try:
                self.rf_model = joblib.load(rf_path)
                self.is_trained = True
                logger.info(f"Loaded Random Forest model from {rf_path}")
            except Exception as e:
                logger.error(f"Error loading RF model: {e}")
        
        if os.path.exists(iso_path):
            try:
                self.iso_model = joblib.load(iso_path)
                logger.info(f"Loaded Isolation Forest model from {iso_path}")
            except Exception as e:
                logger.error(f"Error loading Isolation Forest model: {e}")
        
        # Initialize models if not loaded
        if self.rf_model is None:
            self.rf_model = RandomForestClassifier(
                n_estimators=100,
                max_depth=20,
                random_state=42,
                n_jobs=-1
            )
        
        if self.iso_model is None:
            self.iso_model = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_jobs=-1
            )
    
    def train(self, X: pd.DataFrame, y: pd.Series = None):
        """Train the models on provided data."""
        logger.info(f"Training models on {len(X)} samples")
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Random Forest if labels provided
        if y is not None and len(y) > 0:
            X_train, X_test, y_train, y_test = train_test_split(
                X_scaled, y, test_size=0.2, random_state=42
            )
            self.rf_model.fit(X_train, y_train)
            accuracy = self.rf_model.score(X_test, y_test)
            logger.info(f"Random Forest accuracy: {accuracy:.4f}")
        else:
            # Unsupervised training - use RF for feature importance
            self.rf_model.fit(X_scaled, np.zeros(len(X_scaled)))
        
        # Train Isolation Forest (unsupervised)
        self.iso_model.fit(X_scaled)
        
        self.is_trained = True
        
        # Save models
        os.makedirs(Config.MODEL_PATH, exist_ok=True)
        rf_path = os.path.join(Config.MODEL_PATH, Config.RANDOM_FOREST_MODEL)
        iso_path = os.path.join(Config.MODEL_PATH, Config.ISOLATION_FOREST_MODEL)
        
        joblib.dump(self.rf_model, rf_path)
        joblib.dump(self.iso_model, iso_path)
        
        logger.info("Models trained and saved successfully")
    
    def predict_threat_score(self, X: pd.DataFrame) -> np.ndarray:
        """Predict threat scores for input features."""
        if not self.is_trained:
            logger.warning("Models not trained, using default predictions")
            return np.random.uniform(0.3, 0.7, len(X))
        
        try:
            # Scale features
            X_scaled = self.scaler.transform(X)
            
            # Get Random Forest probabilities (if binary classification)
            if hasattr(self.rf_model, 'predict_proba'):
                rf_proba = self.rf_model.predict_proba(X_scaled)
                # Use probability of positive class or max probability
                if rf_proba.shape[1] > 1:
                    rf_scores = rf_proba[:, 1] if rf_proba.shape[1] == 2 else rf_proba.max(axis=1)
                else:
                    rf_scores = rf_proba.flatten()
            else:
                rf_scores = self.rf_model.decision_function(X_scaled)
                # Normalize to 0-1
                rf_scores = (rf_scores - rf_scores.min()) / (rf_scores.max() - rf_scores.min() + 1e-8)
            
            # Get Isolation Forest anomaly scores
            iso_scores = self.iso_model.score_samples(X_scaled)
            # Normalize and invert (lower score = more anomalous)
            iso_scores = 1 - ((iso_scores - iso_scores.min()) / (iso_scores.max() - iso_scores.min() + 1e-8))
            
            # Combine scores (weighted average)
            combined_scores = 0.6 * rf_scores + 0.4 * iso_scores
            
            # Clip to [0, 1]
            combined_scores = np.clip(combined_scores, 0.0, 1.0)
            
            return combined_scores
            
        except Exception as e:
            logger.error(f"Error predicting threat scores: {e}")
            return np.random.uniform(0.3, 0.7, len(X))
    
    def classify_severity(self, threat_scores: np.ndarray) -> List[str]:
        """Classify severity based on threat scores."""
        severities = []
        thresholds = Config.SEVERITY_THRESHOLDS
        
        for score in threat_scores:
            if score >= thresholds['critical']:
                severities.append('Critical')
            elif score >= thresholds['high']:
                severities.append('High')
            elif score >= thresholds['medium']:
                severities.append('Medium')
            else:
                severities.append('Low')
        
        return severities


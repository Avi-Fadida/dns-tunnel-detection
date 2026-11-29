"""Fit the Random Forest model on labeled training rows."""

from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from features import FEATURES


def train(training_data: pd.DataFrame, output_dir: Path, seed: int = 42) -> None:
    """Fit and save the Random Forest using the shared feature schema."""
    model = RandomForestClassifier(n_estimators=100, class_weight="balanced",
                                   random_state=seed, n_jobs=-1)
    model.fit(training_data[list(FEATURES)], training_data["label"])
    joblib.dump(model, output_dir / "rf_model.joblib")

"""Fit the Isolation Forest and scaler using benign training rows."""

from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from features import FEATURES


def train(training_data: pd.DataFrame, output_dir: Path, seed: int = 42) -> None:
    """Fit and save the scaler and Isolation Forest on benign rows only."""
    benign = training_data.loc[training_data["label"] == 0, list(FEATURES)]
    scaler = StandardScaler()
    model = IsolationForest(contamination=0.01, random_state=seed)
    model.fit(scaler.fit_transform(benign))
    joblib.dump(model, output_dir / "iso_forest.joblib")
    joblib.dump(scaler, output_dir / "scaler.joblib")

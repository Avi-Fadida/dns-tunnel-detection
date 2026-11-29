"""Scores query names with the project's three optional ML models."""

import warnings
from pathlib import Path
from typing import Sequence

import joblib
import pandas as pd
import torch
from sklearn.exceptions import InconsistentVersionWarning

from features import FEATURES, extract_features
from train_lstm import VOCAB_SIZE, DnsLstm, encode_name


class HybridEnsemble:
    """Load verified model artifacts and score DNS names with the ensemble."""

    def __init__(self, models_dir: str | Path) -> None:
        models_dir = Path(models_dir)
        from train_models import load_training_manifest

        self.training_manifest = load_training_manifest(models_dir)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", InconsistentVersionWarning)
                self.rf = joblib.load(models_dir / "rf_model.joblib")
                self.iso_forest = joblib.load(models_dir / "iso_forest.joblib")
                self.scaler = joblib.load(models_dir / "scaler.joblib")
        except InconsistentVersionWarning as exc:
            raise ValueError("Model version mismatch. Retrain with the installed scikit-learn version.") from exc
        self.rf.set_params(n_jobs=1)
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        if self.device.type == "cpu":
            torch.set_num_threads(1)
        self.lstm = DnsLstm(VOCAB_SIZE).to(self.device)
        self.lstm.load_state_dict(torch.load(models_dir / "lstm_model.pth", map_location=self.device,
                                             weights_only=True))
        self.lstm.eval()

    def predict(self, domain_name: str) -> dict[str, int | float]:
        """Return the model votes for one DNS name."""
        return self.predict_many([domain_name])[domain_name]

    def predict_many(self, domain_names: Sequence[str]) -> dict[str, dict[str, int | float]]:
        """Return model votes for a batch of DNS names."""
        rows = pd.DataFrame([extract_features(domain_name) for domain_name in domain_names],
                            columns=list(FEATURES))
        rf_votes = self.rf.predict(rows)
        iso_votes = self.iso_forest.predict(self.scaler.transform(rows)) == -1
        names = torch.tensor([encode_name(domain_name) for domain_name in domain_names],
                             dtype=torch.long, device=self.device)
        with torch.inference_mode():
            probabilities = self.lstm(names).tolist()
        return {
            domain_name: {"rf_pred": int(rf_pred), "iso_pred": int(iso_pred), "lstm_prob": prob,
                          "lstm_pred": int(prob >= 0.5)}
            for domain_name, rf_pred, iso_pred, prob in zip(domain_names, rf_votes, iso_votes, probabilities)
        }

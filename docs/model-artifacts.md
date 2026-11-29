# Optional machine-learning models

DNS Sentinel's rolling rules work without model files or machine-learning packages. The optional ensemble adds Random Forest, Isolation Forest, and character-level LSTM scores.

## Try the models with synthetic data

Run these commands from the repository root in the virtual environment. Stop any previous dashboard with **Ctrl+C** first.

```bash
python -m pip install -r requirements.txt
python examples/generate_demo.py
python src/train_models.py --manifest data/synthetic/train.json --output models/synthetic-demo
python src/dashboard.py --replay data/synthetic/synthetic-dns.pcap --models models/synthetic-demo --observe-behavior
```

Open [the dashboard](http://127.0.0.1:5000). Look for the loaded model status, then expand the row under **Tunnel alerts**. It shows both forest votes and the LSTM score beside the rolling-window and reply evidence.

The generator creates separate training names under reserved `.test` domains. The replay names come from the bundled CSV files. Both are synthetic. The exact scores can vary by dependency version or device. The trainer expects a new output directory. Use a different path in both commands if you run training again.

## Train on labeled captures

Install the full dependencies with `python -m pip install -r requirements.txt`. Train from a manifest with `role: train`:

```bash
python src/train_models.py --manifest data/train.json --output models/run-001
```

The output directory must be new. Training uses a fixed seed and writes the model files plus `training_manifest.json`, which records source and artifact hashes, dependency versions, row counts, and training fingerprints. See [evaluation](evaluation.md) for the manifest format and split checks.

Evaluate against separate captures:

```bash
python src/evaluate_models.py --manifest data/test.json --models models/run-001 --observe-behavior
```

The evaluator verifies model hashes and checks the supplied captures against recorded training sources and fingerprints. Hashes detect changes and direct reuse; they do not prove where an artifact came from. Joblib files can execute code when loaded, so only use model directories you trust. If model loading fails, the dashboard keeps the rolling detector available and reports ML as unavailable.

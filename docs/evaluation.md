# Evaluating captures

The evaluator replays labeled DNS captures through the same rolling detector used by the dashboard. It can also run the behavior observer and an optional model ensemble.

## Manifest

Save a UTF-8 JSON manifest. Capture paths are relative to the manifest file. Session times are seconds from the first supported DNS query in a capture.

```json
{
  "role": "test",
  "captures": [
    {"path": "benign.pcapng", "sessions": []},
    {
      "path": "mixed.pcapng",
      "sessions": [
        {"client": "192.0.2.10", "domain": "tunnel.example", "start": 30, "end": 90}
      ]
    }
  ]
}
```

An empty `sessions` list labels the whole capture benign. In a mixed capture, list each known tunnel session; alerts outside those sessions remain unmatched. Session fields can constrain client, server, domain, and start/end time. Use `role: validation` for validation data and `role: train` for model training.

Run evaluation with:

```bash
python src/evaluate_models.py --manifest test.json --observe-behavior --split-mode strict-domain
```

Add `--models PATH` to evaluate the hybrid ensemble. Results report the rolling rules, hybrid detector, model-only votes, behavior observer, and combined findings separately.

## Data separation

`strict-domain` rejects repeated query names, registered domains, labeled sessions, or exact capture contents across compared splits. `session` allows registered-domain overlap but still rejects repeated query names, matching sessions, and exact capture reuse. This represents distinct sessions under a recurring domain; it does not guarantee statistical independence.

Pass `--validation-manifest validation.json` to compare validation and test data. For ML evaluation, test and validation data are also checked against the model's training source hashes and fingerprints. These checks catch direct reuse, but cannot prove independent collection or prevent every form of leakage. Do not tune against test results.

## Metrics and limits

- **Session recall:** labeled tunnel sessions with at least one matching alert divided by the number of labeled sessions.
- **Alert precision:** alerts matched to a labeled tunnel session divided by all alerts. Unmatched alerts in mixed captures count against precision.
- **False alerts per hour:** alerts in wholly benign captures divided by the time from their first to last supported DNS query. This is not the full PCAP duration.
- **Detection latency:** median time from session start to the first matching alert. When no start time is given, the first matching query is used.

Results depend on capture coverage and label quality. A short benign capture gives an unstable false-alert rate. The bundled traces are synthetic; they do not measure real-world detection quality. A useful independent benchmark needs labeled tunnel sessions, representative benign traffic with timestamps, separate training/validation/test captures, and the exact same test set for each method. No independent benchmark result is included in this repository.

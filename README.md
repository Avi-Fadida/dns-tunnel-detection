<h1 align="center">
  <img src="docs/images/readme-banner.svg" alt="DNS Sentinel — DNS tunnel detection and traffic analysis">
</h1>

<p align="center">
  Inspect live DNS traffic or replay a capture to see which queries raised an alert and why.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white" alt="Python 3.11 and 3.12">
  <img src="https://img.shields.io/badge/Scapy-packet%20capture-167D70?style=flat-square" alt="Scapy packet capture">
  <img src="https://img.shields.io/badge/Flask-local%20dashboard-3E4348?style=flat-square&amp;logo=flask&amp;logoColor=white" alt="Flask dashboard">
  <a href="https://github.com/Avi-Fadida/dns-tunnel-detection/actions/workflows/ci.yml"><img src="https://github.com/Avi-Fadida/dns-tunnel-detection/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> · <a href="#dashboard-tour">Dashboard tour</a> · <a href="#detection">Detection</a> · <a href="#evaluation">Evaluation</a>
</p>

[![DNS Sentinel dashboard showing suspicious queries, a tunnel alert, and reply correlation during a synthetic replay](docs/images/dashboard.jpg)](docs/images/dashboard.jpg)

*Recent queries from a synthetic PCAP replay. Click any screenshot to open it at full size.*

## 🔎 What is DNS tunneling?

A normal DNS lookup asks for information about a name such as `www.example.org`. In a DNS tunnel, software can use parts of a query name, or records in the reply, to carry other data. A resolver still sees DNS traffic. A defender might see many new subdomains under one domain, often with long labels that look unlike ordinary hostnames.

DNS Sentinel uses those patterns to surface traffic worth investigating. The dashboard separates individual suspicious queries, tunnel alerts based on multiple queries, and independent observations about new subdomain activity.

<a name="quick-start"></a>

## ▶️ Quick start

The CSV demo runs without packet capture, administrator access, or model files.

**1. Clone the repo.** Install Python 3.11 or 3.12, then run:

```bash
git clone https://github.com/Avi-Fadida/dns-tunnel-detection.git
cd dns-tunnel-detection
```

**2. Create a virtual environment.**

| Windows PowerShell | macOS or Linux |
| --- | --- |
| `python -m venv .venv` | `python3 -m venv .venv` |
| `.\.venv\Scripts\Activate.ps1` | `source .venv/bin/activate` |

If PowerShell blocks activation, replace `python` in the next steps with `.\.venv\Scripts\python.exe`.

**3. Install and replay.**

```bash
python -m pip install -r requirements-core.txt
python src/dashboard.py --replay examples/tunnel-like.csv --observe-behavior
```

**4. Open the dashboard** at [127.0.0.1:5000](http://127.0.0.1:5000). Open **Tunnel alerts**, then click the alert badge to expand the evidence. Open **Behavior observations** for the subdomain count.

<a name="dashboard-tour"></a>

## 🖥️ Dashboard tour

### 1. Follow a suspicious query to an alert

In **Recent queries**, early unusual names are marked **Suspicious**. When the rolling rule first fires, the dashboard records a **Tunnel alert**. Later queries meeting the same rule while the group is in cooldown appear as **Ongoing activity**.

![Eight queries in arrival order. Three have no signal, four are suspicious, and the fifth distinct suspicious name triggers the alert.](docs/images/alert-window.svg)

### 2. Read the alert and its DNS reply

In the alert below, compare **Alert window**, **Suspicious queries**, and **DNS response**. The rolling rule counted five suspicious names among eight queries in the 60-second window. The matched reply showed `NXDOMAIN` (code 3) with zero answers, 18 ms after the request. Those reply fields give the alert more context.

[![Tunnel alerts view with the alert window, suspicious fraction, and correlated DNS response expanded](docs/images/tunnel-alert.jpg)](docs/images/tunnel-alert.jpg)

### 3. Check the separate behavior observation

This view shows a burst of **12 newly seen names in one minute**. The baseline was still learning, so it used the initial threshold. This view can also record bursts of ordinary-looking names when the detector has no tunnel alert.

[![Behavior observations view showing 12 newly seen names, the initial threshold, and the matched reply](docs/images/behavior-observation.jpg)](docs/images/behavior-observation.jpg)

### Reproduce the screenshot replay

Stop the CSV demo with **Ctrl+C**, then generate and replay the offline PCAP:

```bash
python examples/generate_demo.py
python src/dashboard.py --replay data/synthetic/synthetic-dns.pcap --observe-behavior
```

The [generator](examples/generate_demo.py) uses the bundled CSV names and writes 19 synthetic requests with matching replies. It sends no network traffic. With the default rules, expect 19 queries, 19 matched replies, one tunnel alert, and one behavior observation. The alert's reply shows an 18 ms interval built into the capture. Windows packet replay may need Npcap when Scapy initializes. The CSV demo above needs no capture driver.

## 📡 Other ways to run it

Use one input at a time. Press **Ctrl+C** to stop the dashboard before switching modes.

| Input | Command |
| --- | --- |
| Live UDP capture | `python src/dashboard.py --observe-behavior` |
| Live capture on a specific interface | `python src/dashboard.py --interface "Wi-Fi" --observe-behavior` |
| Replay a PCAP or PCAPNG | `python src/dashboard.py --replay captures/sample.pcap --observe-behavior` |
| Replay ordinary synthetic lookups | `python src/dashboard.py --replay examples/normal.csv` |
| Windows DNS Client events | `python src/dashboard.py --windows-dns --observe-behavior` |

Replace `"Wi-Fi"` with your Scapy interface name and `captures/sample.pcap` with a capture you have permission to inspect. Live packet capture needs interface permissions and [Npcap](https://npcap.com/) on Windows. Resolver CSV streams and Windows events supply queries only.

<details>
<summary>Set up the optional Windows DNS Client event log</summary>

Scapy remains the default. To use the Windows event source, open **PowerShell as Administrator** and run:

```powershell
$channel = 'Microsoft-Windows-DNS-Client/Operational'
wevtutil.exe gl $channel
wevtutil.exe sl $channel /e:true
wevtutil.exe gl $channel
```

Check for `enabled: true`, then start `python src/dashboard.py --windows-dns --observe-behavior` from the project folder using the virtual environment. The application needs read access to the channel. Use an elevated shell if your account cannot read it. This mode follows new query events and has no packet-level reply evidence.

To stop, press **Ctrl+C**. If you enabled the channel just for this project, restore the prior setting from an administrator shell:

```powershell
wevtutil.exe sl 'Microsoft-Windows-DNS-Client/Operational' /e:false
```

The Windows event log can contain real DNS names and computer names. Use the synthetic capture for screenshots and other public examples. [Microsoft's wevtutil reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)

</details>

<details>
<summary>Capture troubleshooting and optional logs</summary>

- **Listening with no queries?** Check the interface, then try a normal lookup such as `nslookup example.org`. Cached lookups and DNS over HTTPS may produce no visible UDP DNS packets.
- **No reply details?** Check that Scapy or the PCAP can see both directions. A resolver CSV has no matching replies.
- **Port already in use?** Add `--port 5001` and open [127.0.0.1:5001](http://127.0.0.1:5001).
- **Want to keep the findings?** Add `--alert-log alerts.jsonl --observation-log observations.jsonl` to your dashboard command. Logs can contain DNS names and client addresses, so keep captures and logs private.

Run `python src/dashboard.py --help` for all input and policy options.

</details>

<a name="detection"></a>

## 🧭 How it works

![Traffic flow from packet capture and query logs through the worker to the rolling detector, behavior observer, reply correlator, and dashboard](docs/images/traffic-flow.svg)

| Part | What it looks for |
| --- | --- |
| **Rolling detector** | Checks for long query names and long labels with high character entropy, a measure of how varied the characters are. Groups queries by client and registered domain where possible. In the default 60-second window, a tunnel alert requires at least five distinct suspicious names and at least half the queries in the group to be suspicious. A 10-minute window also checks sustained activity. |
| **Behavior observer** | Counts newly seen names under the same domain for each client. Checks 1-minute and 1-hour windows and uses recent history to adjust the threshold. It reports separately from the tunnel detector. |
| **Reply correlator** | Matches UDP requests and replies using the transaction ID, endpoints, ports, query name, and type. Adds the response code, answer count, and timing to the original evidence. |

### Optional machine learning

| Model | How it scores a query name |
| --- | --- |
| Random Forest | Learns from benign and tunnel labels using features such as name length, entropy, and digit ratio. |
| Isolation Forest | Fits on benign names and flags unusual combinations of those same features. |
| Character LSTM | Learns from labeled character sequences to score the name directly. |

Two model votes can make a query count toward the same rolling rule that uses high-entropy labels. A single vote can mark a query for review.

[![Expanded alert showing Random Forest and Isolation Forest votes, the LSTM score, and rule evidence during synthetic replay](docs/images/ml-alert.jpg)](docs/images/ml-alert.jpg)

The screenshot shows the three outputs from models fitted on separate synthetic names. Use the [model demo instructions](docs/model-artifacts.md#try-the-models-with-synthetic-data) to reproduce the scored alert. The demo checks that model scoring works. It does not measure detection accuracy. The [detection guide](docs/detection.md) describes the thresholds, observer baseline, and reply logs.

<a name="evaluation"></a>

## 🧪 Testing and evaluation

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
python -m ruff check src tests examples
python src/evaluate_models.py --demo --observe-behavior
```

CI runs pytest and Ruff on Python 3.11 and 3.12. Tests cover parsing and request/reply matching, rolling windows and cooldowns, observer behavior, model provenance, dataset separation, and dashboard response updates.

The evaluator uses capture manifests to compare rules, the hybrid detector, and the observer. It reports session recall, alert precision, false alerts per hour of observed benign traffic, and detection latency. The synthetic demo is a workflow check. This repo includes no independent benchmark on real traffic. See [evaluation](docs/evaluation.md) for label formats, split modes, and metric definitions.

## Known limits

- Packet capture covers DNS over UDP port 53. DNS over TCP, TLS, and HTTPS are outside that capture path.
- Ordinary services can generate bursts of new names. A quiet tunnel can stay below the thresholds.
- The dashboard is a local monitoring tool. Alerts are leads for investigation and carry no blocking action.

## Project layout

| Path | Contents |
| --- | --- |
| [`src/dns_sentinel/`](src/dns_sentinel/) | DNS events, UDP reply matching, and rolling rules |
| [`src/`](src/) | Dashboard entry point, observer, evaluator, and model training |
| [`src/web_app/`](src/web_app/) | Flask templates, JavaScript, and CSS |
| [`examples/`](examples/) · [`tests/`](tests/) · [`docs/`](docs/) | Synthetic traces, automated tests, and guides |

Core dependencies are **Scapy** for packets, **tldextract** for domain grouping, and **Flask** for the dashboard. Optional model dependencies are **pandas**, **scikit-learn**, **PyTorch**, and **joblib**.

## Data and credits

- The examples use reserved names and documentation addresses. [RFC 2606](https://www.rfc-editor.org/rfc/rfc2606) · [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)
- The [DNS Tunnel Datasets collection](https://github.com/ggyggy666/DNS-Tunnel-Datasets) is an external source of captures for further evaluation.

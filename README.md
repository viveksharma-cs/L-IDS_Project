# L-IDS: Lightweight Intrusion Detection for Cloud VMs

L-IDS is a Python prototype that turns virtual machine telemetry into a live anomaly dashboard. It normalizes metrics, builds a rolling statistical baseline, and flags sustained deviations. The dashboard shows how the anomaly score changes over time, which metric contributed most, and what was recorded in the alert log.

## Quick start: run the demo without a VM

Use **Python 3.11**. Simulation mode generates synthetic telemetry locally and does not require VirtualBox. The browser needs internet access to load the dashboard's Chart.js and Socket.IO scripts.

**Windows (PowerShell)**

```powershell
git clone https://github.com/viveksharma-cs/L-IDS_Project.git
cd L-IDS_Project/code
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py --mode sim
```

**Linux / macOS** (with Python 3.11 installed)

```bash
git clone https://github.com/viveksharma-cs/L-IDS_Project.git
cd L-IDS_Project/code
python3.11 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python main.py --mode sim
```

Open **http://127.0.0.1:5000**. Wait about a minute for the baseline to calibrate. Then choose a scenario under **Attack Simulation Controls** and watch the anomaly score and alert feed. These controls change only synthetic metric values; they do not generate real attacks or network traffic. Use **Export CSV** to inspect recent alerts in a spreadsheet.

## How the data flows

```text
Synthetic or VirtualBox metrics → Normalize and compute rolling features
                               → Compare with an adaptive baseline
                               → Score deviations → Dashboard and CSV alerts
```

- [Metric simulator](code/data_generator.py): generates CPU, memory, disk and network readings.
- [Preprocessor](code/preprocessor.py): normalizes incoming samples and computes rolling features.
- [Anomaly detector](code/detector.py): uses an exponential moving average and thresholds to flag persistent deviations.
- [Flask dashboard](code/main.py): streams metrics and scores via Socket.IO and exports alerts as CSV.

## Optional: monitor a VirtualBox VM

On a Windows host with VirtualBox installed at its default path, start your VM and run the following from `code/`, using the same environment as above. Replace `Your VM Name` with the exact name shown in VirtualBox.

```powershell
.\.venv\Scripts\python.exe main.py --mode real --vm 'Your VM Name'
```

The [VirtualBox collector](code/collector_vbox.py) queries host-side metrics. Guest memory is estimated against a fixed 4 GB assumption and disk I/O is a proxy, not a measured value. Missing readings may appear as zero. Treat this as a local research demo, not a production IDS or evidence of attack detection accuracy.

## Research

[Lightweight Intrusion Detection System for Cloud Virtual Machines: A VMM-Level Statistical Approach](https://doi.org/10.1109/CISCT69589.2026.11726967), IEEE CISCT 2026.

## Project credits

**Team:** Vivek Sharma, Ritika Kalra, Rudra Mohan, Lakshya Raj, and Mohammad Anas.  
**Supervisor:** Dr. Sandeep Saxena, School of Computer Science and Engineering, IILM University.

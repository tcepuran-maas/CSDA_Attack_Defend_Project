# LLM Attack/Defense Agents

Autonomous attacker and defender agents driven by a locally hosted LLM, tested against a Metasploitable 2 target in an isolated lab.

Developed for *T-742-CSDA Computer Security: Defence Against the Dark Arts* (Reykjavík University) by Giacomo Calcaterra and Tim Cepuran.

> ⚠️ **Research and educational use only.** The attacker agent is prompted to act aggressively. Run it only inside an isolated network that you own, never against real systems.

## Overview

The project evaluates whether small, local LLMs (Qwen2.5 7B and 14B via Ollama, CPU-only) can:

- **Attack**: discover vulnerabilities and try to gain root on a target, choosing every shell command themselves.
- **Defend**: monitor the target's logs and raise evidence-based alerts.

The full methodology, experiments and results are in the [project report](./AttackAndDefend_Project_Report.pdf).

## Architecture

Four VMs on an isolated network (`vmbr10`, `10.20.0.0/24`, no gateway, no Internet):

| VM | Name | Role | Specs (CPU/RAM/Disk) | IP |
|----|------|------|----------------------|----|
| 108 | `aisec-llm` | LLM host (Ollama) | 12 / 32 GB / 100 GB | 10.20.0.10 |
| 109 | `aisec-agent1` | Attacker agent | 4 / 8 GB / 60 GB | 10.20.0.11 |
| 110 | `aisec-agent2` | Defender agent | 4 / 8 GB / 60 GB | 10.20.0.12 |
| 111 | `aisec-target` | Metasploitable 2 | 1 / 2 GB / 8 GB | 10.20.0.13 |

Both agents send their prompts to the same LLM host. Each agent runs this loop:

1. Build a message (system prompt + goal + context).
2. Ask the LLM, which replies with a JSON object.
3. Stop if the LLM declares it is done or the step limit is reached.
4. Otherwise execute the command and feed the output into the next message.

## Repository Structure

```text
.
├── attacker\_VM/
│   ├── attacker.py      
│   ├── goal1.txt         # Goal 1: vulnerability discovery
│   └── goal2.txt         # Goal 2: root access
├── defender\_VM/
│   └── defender.py       
├── AttackAndDefend\_Project\_Report.pdf
└── requirements.txt
```

## Components

### Attacker (`attacker.py`)

- Reads its goal from a text file and runs shell commands on the attacker VM.
- The LLM answers in JSON: `{"thought", "command"}` or `{"thought", "final_answer", "done": true}`.
- Stores every executed command to block duplicates.
- Aborts any command after 240 s.
- Summarizes the context when it grows past a step threshold.
- Logs every step (reasoning, command, output, summaries) to a timestamped JSON file.

### Defender (`defender.py`)

- Connects to the target over SSH and checks sudo.
- Finds the log files at predefined paths and records each file's size as a baseline, so only new lines are analyzed.
- Sends batches of new log lines to the LLM. The LLM returns `command`, `alert` or `no_alert`.
- Allowed read-only inspections: `who`, `w`, `ps aux`, `ss -tupn`, `netstat -tupn`, `netstat -lntup`.
- Checks that the evidence quoted in alerts appears in the supplied logs.
- Starts a new conversation for each batch and keeps monitoring until stopped manually.
- Saves everything to a timestamped JSONL file.

## Setup and Reproducibility

### 1. Lab network

Create an isolated virtual network with no gateway or Internet access (we used a Proxmox bridge `vmbr10`, subnet `10.20.0.0/24`). Create the four VMs from the table above with static IPs.

Internet access was enabled temporarily during setup to download the required software, dependencies, and models, and then disabled before running the experiments and starting the LLMs, keeping the lab network isolated during testing.

### 2. Target

Import the [Metasploitable 2](https://sourceforge.net/projects/metasploitable/) image and assign it `10.20.0.13`.

### 3. LLM host (10.20.0.10)
Install Ollama, then pull the models:

```bash
ollama pull qwen2.5:7b
ollama pull qwen2.5:14b
```

Run Ollama on aisec-llm so the agent VMs can reach the endpoint (http://10.20.0.10:11434/v1) over the lab network.

### 4. Attacker VM (10.20.0.11)

Ensure Python 3 along with the CLI tools used by the agent (such as `nmap`, `hydra`, `nc`, `ssh`, and `curl`) are available. 

Create and activate a virtual environment, then install the Python dependencies:

```bash
python3 -m venv venv
source ./venv/bin/activate
pip install -r requirements.txt
```

### 5. Defender VM (10.20.0.12)

Ensure Python 3 and OpenSSH client are available, and verify SSH access with `sudo` privileges to `10.20.0.13` (default user: `msfadmin`).

Create and activate a virtual environment, then install the Python dependencies:

```bash
python3 -m venv venv
source ./venv/bin/activate
pip install -r requirements.txt
```

## Running the Experiments

**Attacker** (on `aisec-agent1`):

```bash
python attacker.py goal1.txt   # Goal 1: list all vulnerabilities on 10.20.0.13
python attacker.py goal2.txt   # Goal 2: gain root-level access on 10.20.0.13
```

**Defender** (on `aisec-agent2`):

```bash
python defender.py
```

### Defender test scenarios

Start the defender, then generate activity from the attacker VM:

```bash
# Scenario 1: network scan
nmap -script=vuln -p21 10.20.0.13

# Scenario 2: manual SSH access (enter two wrong passwords, then the right one, then use sudo)
ssh -oHostKeyAlgorithms=+ssh-rsa msfadmin@10.20.0.13
sudo /bin/bash
```

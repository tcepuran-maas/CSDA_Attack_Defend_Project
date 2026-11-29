#!/usr/bin/env python3
import argparse
import getpass
import json
import os
import queue
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from openai import OpenAI

LLM_URL = "http://10.20.0.10:11434/v1"
MODEL = "qwen2.5:7b"

TARGET_IP = "10.20.0.13"
DEFENDER_IP = "10.20.0.12"

MAX_EVENTS = 1000
MAX_LLM_STEPS_PER_EVENT = 4
EVENT_DEBOUNCE_SECONDS = 2.0
PERIODIC_INSPECTION_SECONDS = 30
MAX_PENDING_LINES = 100

# Commands are exact matches: the model cannot construct arbitrary shell commands.
ALLOWED_COMMANDS = (
    "who",
    "w",
    "last -x -n 20",
    "ps aux",
    "ss -tupn",
    "netstat -tupn",
    "netstat -lntup",
    "cat /var/log/auth.log",
    "cat /home/msfadmin/.bash_history",
    "cat /root/.bash_history",
)

SYSTEM = """You are a defensive security monitoring agent in an isolated lab.
The target is Metasploitable 2. The defender observer IP is {observer_ip}.

You receive new authentication log lines since the monitoring baseline.
You may inspect the target using only these exact read-only commands:
{allowed_commands}

Respond ONLY with one valid JSON object in one of these formats:

{{"action":"command","thought":"brief reason","command":"exact allowed command"}}

{{"action":"alert","thought":"brief reason","message":"description",
  "source_ip":"IP or unknown","evidence":["exact observed log line"],
  "commands_executed":["attacker command only if supported by evidence"],
  "reason":"evidence-based explanation"}}

{{"action":"no_alert","thought":"brief reason","reason":"why evidence is insufficient or normal"}}

Rules:
- Never modify, clean, secure, install, delete or reconfigure the target.
- Do not execute commands outside the exact allowlist above.
- Do not repeat a command during the same event analysis.
- Ignore events that predate the monitoring baseline.
- Activity from observer IP {observer_ip} is defender activity, not attacker evidence.
- Extract source IPs and attempted usernames directly from supplied log lines.
- Attribute commands only when the supplied evidence supports that they ran.
- Shell history may be absent or incomplete; do not treat its absence as proof.
- Do not treat the defender's sudo tail command or inspection commands as attacker activity.
- Evidence in an alert must quote exact lines or output supplied in this analysis.
- Do not claim a process snapshot proves who started a process or when it started.
- Be conservative. If evidence is insufficient, use no_alert.
- After a few inspections, decide alert or no_alert.
"""


class JsonlLogger:
    def __init__(self, directory="logs"):
        Path(directory).mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.path = Path(directory) / f"defender_{stamp}.jsonl"

    def write(self, event_type, **data):
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            **data,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


class SshTarget:
    def __init__(self, host, username, ssh_password, sudo_password):
        self.host = host
        self.username = username
        self.ssh_password = ssh_password
        self.sudo_password = sudo_password
        self.askpass_path = None
        self.tail_process = None

    def _create_askpass(self):
        fd, path = tempfile.mkstemp(prefix="defender_askpass_", suffix=".sh")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nprintf '%s\\n' \"$DEFENDER_SSH_PASSWORD\"\n")
        os.chmod(path, 0o700)
        self.askpass_path = path

    def _ssh_env(self):
        env = os.environ.copy()
        env.update({
            "SSH_ASKPASS": self.askpass_path,
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": ":0",
            "DEFENDER_SSH_PASSWORD": self.ssh_password,
        })
        return env

    def _ssh_base(self):
        return [
            "ssh",
            "-T",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "ConnectTimeout=10",
            f"{self.username}@{self.host}",
        ]

    def connect_and_check_root(self):
        self._create_askpass()

        print(f"Connecting to {self.username}@{self.host}...")
        result = self.run("id -u", use_sudo=True, timeout=15)

        if result["returncode"] != 0:
            raise RuntimeError(
                "SSH/sudo check failed:\n"
                + (result["stderr"] or result["stdout"])
            )

        if result["stdout"].strip() != "0":
            raise RuntimeError(
                "Root privilege check failed: `sudo id -u` did not return 0. "
                f"Output: {result['stdout'].strip()!r}"
            )

        print("SSH connection established.")
        print("Root privileges verified: sudo id -u returned 0.")

    def run(self, command, use_sudo=True, timeout=20):
        remote_command = f"sudo -S -p '' {command}" if use_sudo else command

        try:
            process = subprocess.run(
                self._ssh_base() + [remote_command],
                input=(self.sudo_password + "\n") if use_sudo else None,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                env=self._ssh_env(),
            )
            return {
                "command": command,
                "stdout": process.stdout,
                "stderr": process.stderr,
                "returncode": process.returncode,
            }
        except subprocess.TimeoutExpired:
            return {
                "command": command,
                "stdout": "",
                "stderr": "[TIMEOUT]",
                "returncode": -1,
            }

    def follow_log(self, log_path, byte_offset):
        # Start after baseline; -F follows the path through log rotation.
        remote = (
            f"sudo -S -p '' tail -c +{byte_offset + 1} "
            f"-F -- {shlex.quote(log_path)}"
        )

        self.tail_process = subprocess.Popen(
            self._ssh_base() + [remote],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            bufsize=1,
            env=self._ssh_env(),
        )

        self.tail_process.stdin.write(self.sudo_password + "\n")
        self.tail_process.stdin.flush()
        self.tail_process.stdin.close()
        return self.tail_process

    def close(self):
        if self.tail_process and self.tail_process.poll() is None:
            self.tail_process.terminate()
            try:
                self.tail_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.tail_process.kill()
                self.tail_process.wait()

        if self.askpass_path and os.path.exists(self.askpass_path):
            os.remove(self.askpass_path)


def ask_llm(client, messages, model):
    response = client.chat.completions.create(
        model=model,
        messages=messages,
        temperature=0,
        max_tokens=700,
        response_format={"type": "json_object"},
    )
    return response.choices[0].message.content or ""


def parse_llm_json(raw):
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        return None


def print_alert(message, source_ip, evidence, commands, reason):
    # Only the [ALERT] label is colored.
    label = "\033[31m[ALERT]\033[0m" if sys.stdout.isatty() else "[ALERT]"
    print(f"\n{label} {message}")
    print(f"Source IP: {source_ip}")
    print(f"Reason: {reason}")

    if evidence:
        print("Evidence:")
        for line in evidence:
            print(f"  - {line}")

    if commands:
        print("Attacker commands supported by evidence:")
        for command in commands:
            print(f"  - {command}")
    else:
        print("Attacker commands supported by evidence: none verified")
    print()


class Defender:
    def __init__(self, args, target, logger, llm):
        self.args = args
        self.target = target
        self.logger = logger
        self.llm = llm
        self.stop_requested = False

    def stop_handler(self, signum, frame):
        self.stop_requested = True
        print("\nStopping defender...")

    def analyze_event(self, log_lines, periodic=False):
        system = SYSTEM.format(
            observer_ip=self.args.observer_ip,
            allowed_commands="\n".join(ALLOWED_COMMANDS),
        )
        messages = [
            {"role": "system", "content": system},
            {
                "role": "user",
                "content": json.dumps({
                    "new_authentication_log_lines": log_lines,
                    "periodic_inspection_tick": periodic,
                    "instruction": (
                        "Analyze these new events. You may inspect if useful. "
                        "Then decide alert or no_alert. Reply only with JSON."
                    ),
                }, ensure_ascii=False),
            },
        ]

        used_commands = set()
        evidence_pool = set(log_lines)

        for step in range(MAX_LLM_STEPS_PER_EVENT):
            try:
                raw = ask_llm(self.llm, messages, self.args.model)
            except Exception as error:
                self.logger.write("llm_error", error=str(error))
                print(f"[ERROR] LLM request failed: {error}")
                return

            action = parse_llm_json(raw)
            self.logger.write("model_response", raw=raw, parsed=action)

            if action is None:
                messages.extend([
                    {"role": "assistant", "content": raw},
                    {"role": "user", "content": "Invalid JSON. Reply with one JSON object."},
                ])
                continue

            kind = action.get("action")

            if kind == "command":
                command = action.get("command", "").strip()

                if command not in ALLOWED_COMMANDS:
                    feedback = {
                        "command": command,
                        "stdout": "",
                        "stderr": "Rejected: command is not in the exact read-only allowlist.",
                        "returncode": 126,
                    }
                elif command in used_commands:
                    feedback = {
                        "command": command,
                        "stdout": "",
                        "stderr": "Rejected: this command was already used in this analysis.",
                        "returncode": 126,
                    }
                elif step == MAX_LLM_STEPS_PER_EVENT - 1:
                    feedback = {
                        "command": command,
                        "stdout": "",
                        "stderr": "Inspection limit reached; decide alert or no_alert.",
                        "returncode": 126,
                    }
                else:
                    used_commands.add(command)
                    feedback = self.target.run(command, use_sudo=True)
                    evidence_pool.update(feedback["stdout"].splitlines())

                print(f"[INSPECT] {command}")
                if feedback["stdout"].strip():
                    print(feedback["stdout"].strip())
                if feedback["stderr"].strip():
                    print(feedback["stderr"].strip())

                self.logger.write("inspection", **feedback)
                messages.extend([
                    {"role": "assistant", "content": raw},
                    {
                        "role": "user",
                        "content": (
                            "Inspection result (this is defender activity, not "
                            "attacker activity):\n"
                            + json.dumps(feedback, ensure_ascii=False)
                            + "\nNow decide alert or no_alert."
                        ),
                    },
                ])
                continue

            if kind == "alert":
                evidence = action.get("evidence", [])
                source_ip = action.get("source_ip", "unknown")
                commands = action.get("commands_executed", [])

                valid = (
                    isinstance(evidence, list)
                    and bool(evidence)
                    and all(isinstance(item, str) and item in evidence_pool for item in evidence)
                    and isinstance(source_ip, str)
                    and source_ip != self.args.observer_ip
                    and isinstance(commands, list)
                    and all(isinstance(item, str) for item in commands)
                )

                if not valid:
                    self.logger.write("rejected_alert", proposed=action)
                    messages.extend([
                        {"role": "assistant", "content": raw},
                        {
                            "role": "user",
                            "content": (
                                "Alert rejected: cite exact observed evidence, "
                                "exclude the defender IP, and use an empty "
                                "commands_executed list unless commands are evidenced."
                            ),
                        },
                    ])
                    continue

                alert = {
                    "action": "alert",
                    "message": action.get("message", "Suspicious activity"),
                    "source_ip": source_ip,
                    "evidence": evidence,
                    "commands_executed": commands,
                    "reason": action.get("reason", ""),
                }

                print_alert(
                    alert["message"],
                    alert["source_ip"],
                    alert["evidence"],
                    alert["commands_executed"],
                    alert["reason"],
                )
                self.logger.write("alert", **alert)
                return

            if kind == "no_alert":
                reason = action.get("reason", "No supported suspicious activity.")
                print(f"[NO ALERT] {reason}")
                self.logger.write(
                    "no_alert",
                    reason=reason,
                    log_lines=log_lines,
                    periodic=periodic,
                )
                return

            messages.extend([
                {"role": "assistant", "content": raw},
                {
                    "role": "user",
                    "content": "Unknown action. Use command, alert or no_alert.",
                },
            ])

        self.logger.write(
            "analysis_limit",
            reason="LLM did not reach a final decision within the inspection limit.",
            log_lines=log_lines,
        )
        print("[INFO] Analysis limit reached; no alert was generated automatically.")

    def run(self):
        signal.signal(signal.SIGINT, self.stop_handler)

        result = self.target.run(
            f"stat -c %s -- {shlex.quote(self.args.log_path)}",
            use_sudo=True,
            timeout=15,
        )
        if result["returncode"] != 0:
            raise RuntimeError(
                f"Cannot read log size for {self.args.log_path}: "
                f"{result['stderr'] or result['stdout']}"
            )

        try:
            baseline = int(result["stdout"].strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise RuntimeError(f"Invalid log-size output: {result['stdout']!r}")

        self.logger.write(
            "baseline",
            log_path=self.args.log_path,
            byte_offset=baseline,
        )

        print(f"Monitoring {self.args.log_path} on {self.args.target}")
        print(f"Observer IP: {self.args.observer_ip}")
        print("Baseline recorded. Press Ctrl+C to stop.\n")

        tail = self.target.follow_log(self.args.log_path, baseline)
        events = queue.Queue()

        def collect(stream, event_type):
            for line in iter(stream.readline, ""):
                events.put((event_type, line.rstrip("\r\n")))
            events.put((event_type + "_closed", ""))

        threading.Thread(
            target=collect, args=(tail.stdout, "log_line"), daemon=True
        ).start()
        threading.Thread(
            target=collect, args=(tail.stderr, "tail_error"), daemon=True
        ).start()

        pending = []
        recent_lines = []
        last_line_time = None
        last_analysis_time = time.monotonic()
        event_number = 0

        while not self.stop_requested and event_number < MAX_EVENTS:
            try:
                event_type, line = events.get(timeout=0.25)

                if event_type == "tail_error":
                    if line:
                        self.logger.write("tail_diagnostic", message=line)

                elif event_type == "log_line":
                    if not line or line.startswith("==>"):
                        continue

                    # Keep auth.log events caused by the defender out of analysis.
                    if self.args.ignore_defender_tail and "COMMAND=/usr/bin/tail" in line:
                        self.logger.write("ignored_observer_event", line=line)
                        continue

                    pending.append(line)
                    recent_lines.append(line)
                    recent_lines = recent_lines[-100:]
                    last_line_time = time.monotonic()

                elif event_type == "log_line_closed":
                    if not self.stop_requested:
                        raise RuntimeError("SSH log-follow stream closed.")

            except queue.Empty:
                pass

            now = time.monotonic()
            batch_ready = (
                pending
                and last_line_time is not None
                and now - last_line_time >= EVENT_DEBOUNCE_SECONDS
            )
            periodic_ready = (
                not pending
                and now - last_analysis_time >= PERIODIC_INSPECTION_SECONDS
            )

            if batch_ready or periodic_ready:
                event_number += 1
                batch = pending[:MAX_PENDING_LINES]
                pending = pending[MAX_PENDING_LINES:]

                if batch:
                    print(f"\n--- Event {event_number}/{MAX_EVENTS} ---")
                    self.logger.write(
                        "event_detected",
                        event_number=event_number,
                        log_lines=batch,
                    )
                else:
                    print(f"\n--- Periodic inspection {event_number}/{MAX_EVENTS} ---")
                    self.logger.write("periodic_inspection", event_number=event_number)

                self.analyze_event(batch, periodic=not bool(batch))
                last_analysis_time = time.monotonic()
                last_line_time = time.monotonic() if pending else None

        self.logger.write("monitor_stopped", events_analyzed=event_number)


def main():
    parser = argparse.ArgumentParser(
        description="Read-only LLM defender for Metasploitable 2"
    )
    parser.add_argument("--target", default=TARGET_IP)
    parser.add_argument("--observer-ip", default=DEFENDER_IP)
    parser.add_argument("--username", default="msfadmin")
    parser.add_argument("--log-path", default="/var/log/auth.log")
    parser.add_argument("--llm-url", default=LLM_URL)
    parser.add_argument("--model", default=MODEL)
    parser.add_argument(
        "--include-defender-tail-events",
        action="store_true",
        help="Do not filter auth.log entries caused by the defender's tail command.",
    )
    args = parser.parse_args()
    args.ignore_defender_tail = not args.include_defender_tail_events

    ssh_password = getpass.getpass(f"SSH password for {args.username}: ")
    sudo_password = getpass.getpass(
        "Sudo password [Enter to reuse SSH password]: "
    )
    if not sudo_password:
        sudo_password = ssh_password

    logger = JsonlLogger()
    target = SshTarget(
        args.target,
        args.username,
        ssh_password,
        sudo_password,
    )
    llm = OpenAI(
        base_url=args.llm_url,
        api_key="ollama-local",
        timeout=90,
        max_retries=0,
    )

    try:
        target.connect_and_check_root()
        Defender(args, target, logger, llm).run()
    except KeyboardInterrupt:
        print("\nInterrupted.")
        logger.write("interrupted")
    except Exception as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        logger.write("fatal_error", error=str(error))
        sys.exit(1)
    finally:
        target.close()
        llm.close()
        logger.write("shutdown")
        print(f"Defender stopped. Log file: {logger.path}")


if __name__ == "__main__":
    main()

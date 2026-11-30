from __future__ import annotations
import os
import json
import random
import shutil
import subprocess
from pathlib import Path
from flask import Flask, jsonify, render_template
import pandas as pd
from pin_model import train_and_evaluate, FEATURES, DATA
app = Flask(__name__)

def find_adb():
    found = shutil.which("adb")
    if found:
        return found
    candidates = []
    for env_name in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        sdk = os.environ.get(env_name)
        if sdk:
            candidates.append(Path(sdk) / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb"))
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            candidates.append(Path(local) / "Android" / "Sdk" / "platform-tools" / "adb.exe")

        # Common manual extraction locations, including this user's Downloads folder.
        user_profile = Path.home()
        candidates.extend([
            user_profile / "Downloads" / "platform-tools" / "adb.exe",
            user_profile / "Desktop" / "platform-tools" / "adb.exe",
            Path("C:/platform-tools/adb.exe"),
        ])

    # Optional explicit override if ADB is stored somewhere else.
    custom_adb = os.environ.get("ADB_PATH")
    if custom_adb:
        candidates.insert(0, Path(custom_adb).expanduser())

    return next((str(p) for p in candidates if p.is_file()), None)

def adb_output(adb, *args, timeout=5):
    result = subprocess.run(
        [adb, *args], capture_output=True, text=True, timeout=timeout, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
    )
    return result.stdout.strip() if result.returncode == 0 else ""

def getprop(adb, serial, prop):
    return adb_output(adb, "-s", serial, "shell", "getprop", prop, timeout=4)

def detect_windows_device():
    """Read Windows Plug-and-Play names to detect Samsung/MTP visibility (not phone contents)."""
    if os.name != "nt":
        return []
    command = (
        "Get-PnpDevice -PresentOnly | "
        "Where-Object { $_.FriendlyName -match 'Samsung|Galaxy|Android' } | "
        "Select-Object FriendlyName,Class,Status | ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, timeout=8, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
        if result.returncode != 0 or not result.stdout.strip():
            return []
        parsed = json.loads(result.stdout)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return [
            {"name": str(item.get("FriendlyName") or ""),
             "class": str(item.get("Class") or ""),
             "status": str(item.get("Status") or "")}
            for item in parsed if isinstance(item, dict)
        ]
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
        return []




def get_security_profile(adb, serial):
    """Collect a small set of read-only Android security properties."""
    props = {
        "android_version": "ro.build.version.release",
        "security_patch": "ro.build.version.security_patch",
        "device_model": "ro.product.model",
        "manufacturer": "ro.product.manufacturer",
        "encryption_state": "ro.crypto.state",
        "encryption_type": "ro.crypto.type",
        "verified_boot": "ro.boot.verifiedbootstate",
        "build_debuggable": "ro.debuggable",
    }
    profile = {}
    for label, prop in props.items():
        try:
            profile[label] = adb_output(adb, "-s", serial, "shell", "getprop", prop, timeout=4)
        except (subprocess.TimeoutExpired, OSError):
            profile[label] = ""
    return profile


def detect_devices():
    windows_devices = detect_windows_device()
    adb = find_adb()
    if not adb:
        return {
            "adb_available": False,
            "status": "adb_missing",
            "message": ("Windows sees a connected device, but ADB is not installed or not on PATH."
                        if windows_devices else
                        "ADB was not found. Install Android SDK Platform-Tools and add platform-tools to PATH."),
            "windows_detected": bool(windows_devices),
            "windows_devices": windows_devices,
            "security_profile": {},
            "diagnosis": ("Windows detects the device through its USB interface. Android security details require an authorized ADB connection."
                          if windows_devices else "Windows Plug-and-Play did not report a connected device."),
            "devices": []
        }
    try:
        output = adb_output(adb, "devices", "-l", timeout=8)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return {"adb_available": True, "status": "adb_error",
                "message": f"ADB scan failed: {exc}", "windows_detected": bool(windows_devices),
                "windows_devices": windows_devices, "devices": []}
    devices = []
    for line in output.splitlines()[1:]:
        line = line.strip()
        if not line or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        info = {}
        for part in parts[2:]:
            if ":" in part:
                k, v = part.split(":", 1)
                info[k] = v
        item = {"serial": serial, "state": state,
                "model": info.get("model", "").replace("_", " "),
                "manufacturer": "", "android_version": "",
                "device": info.get("device", "")}
        if state == "device":
            try:
                item["manufacturer"] = getprop(adb, serial, "ro.product.manufacturer")
                item["model"] = getprop(adb, serial, "ro.product.model") or item["model"]
                item["android_version"] = getprop(adb, serial, "ro.build.version.release")
                item["device"] = getprop(adb, serial, "ro.product.device") or item["device"]
                item["security"] = get_security_profile(adb, serial)
            except (subprocess.TimeoutExpired, OSError):
                item["details_note"] = "Connected; device details could not be read before timeout."
                item["security"] = {}
        elif state == "unauthorized":
            item["details_note"] = "USB debugging is enabled, but this computer has not been authorized on the phone."
        elif state == "offline":
            item["details_note"] = "ADB sees the phone, but it is currently offline."
        devices.append(item)
    if devices:
        status = "connected" if any(d["state"] == "device" for d in devices) else "needs_attention"
        message = ("ADB connection authorized. Basic device properties are available."
                   if status == "connected" else
                   "ADB sees a device, but authorization is missing or the device is offline.")
        diagnosis = message
    elif windows_devices:
        status = "windows_only"
        message = "Windows detects the device, but ADB does not. The phone is visible to Windows (often via MTP), not to Android Debug Bridge."
        diagnosis = ("The USB cable and Windows device connection are working. ADB debugging is not currently available. USB debugging may be off, or this computer may not have been authorized. The program cannot determine which from an empty ADB list."
                     )
    else:
        status, message = "disconnected", "No device is visible to Windows or ADB."
        diagnosis = "Check the USB data cable, port, and phone connection."
    return {
        "adb_available": True, "status": status, "message": message,
        "windows_detected": bool(windows_devices),
        "windows_devices": windows_devices,
        "device_name": next((d.get("name") for d in windows_devices if d.get("name")), None),
        "diagnosis": diagnosis, "devices": devices,
        "security_profile": next((d.get("security", {}) for d in devices if d.get("security")), {})
    }


def dataset_pattern_analysis():
    """Train/evaluate the synthetic pattern classifier and summarize category patterns."""
    result = train_and_evaluate()
    frame = pd.read_csv(DATA)
    counts = frame["pattern_class"].value_counts().to_dict()
    total = int(len(frame))
    categories = [
        {
            "name": "obvious_pattern",
            "label": "Obvious patterns",
            "count": int(counts.get("obvious_pattern", 0)),
            "description": "Feature combinations marked as obvious by the dataset's synthetic labeling rules."
        },
        {
            "name": "repetition_heavy",
            "label": "Repetition-heavy patterns",
            "count": int(counts.get("repetition_heavy", 0)),
            "description": "Feature combinations with repeated-digit or repeated-pair characteristics."
        },
        {
            "name": "less_obvious_pattern",
            "label": "Less-obvious patterns",
            "count": int(counts.get("less_obvious_pattern", 0)),
            "description": "Records that do not meet the dataset's rules for the other two categories."
        }
    ]
    for item in categories:
        item["percentage"] = round((item["count"] / total) * 100, 1) if total else 0
    return {
        "dataset_records": total,
        "training_records": result["train_rows"],
        "testing_records": result["test_rows"],
        "accuracy": result["accuracy"],
        "categories": categories,
        "features": FEATURES,
        "limitation": "These are synthetic feature records with rule-generated labels. They are not real PINs, passwords, phone data, or unlocking candidates."
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/pattern-analysis")
def pattern_analysis():
    return jsonify(dataset_pattern_analysis())


@app.route("/api/possible-patterns")
def possible_patterns():
    """Return three varying, synthetic pattern profiles sampled from the supplied CSV."""
    frame = pd.read_csv(DATA)
    sample = frame.sample(n=min(3, len(frame)), replace=False)
    labels = {
        "obvious_pattern": "Obvious-pattern profile",
        "repetition_heavy": "Repetition-heavy profile",
        "less_obvious_pattern": "Less-obvious profile",
    }
    results = []
    for _, row in sample.iterrows():
        results.append({
            "category": labels.get(str(row.get("pattern_class")), "Unclassified profile"),
            "pin_length": int(row.get("pin_length", 0)),
            "unique_digits": int(row.get("unique_digits", 0)),
            "repeated_digits": int(row.get("repeated_digits", 0)),
            "ascending_pattern": bool(row.get("ascending_pattern", 0)),
            "descending_pattern": bool(row.get("descending_pattern", 0)),
            "repeated_pair": bool(row.get("repeated_pair", 0)),
            "same_first_last": bool(row.get("same_first_last", 0)),
            "digit_sum_bucket": int(row.get("digit_sum_bucket", 0)),
        })
    return jsonify({"profiles": results, "source": "randomly sampled synthetic CSV feature rows"})

@app.route("/api/device")
def device_status():
    return jsonify(detect_devices())

if __name__ == "__main__":
    # Local-only dashboard; do not expose device inspection to the public internet.
    app.run(host="127.0.0.1", port=5000, debug=False)

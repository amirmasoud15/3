#!/usr/bin/env python3
"""Reassemble bounded hardware evidence from successful Actions check annotations."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess

NAMES = {"system.img", "vendor.img", "odm.img", "product.img"}
SECTIONS = {"inventory", "preservation_assets", "elf_probes",
            "hardware_startup_references", "hal_inventory"}


def api(repo, suffix):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{suffix}"]))


def reassemble(annotations, name):
    legacy, groups = {}, {}
    verified = False
    for annotation in annotations:
        if annotation["title"] == "Download verified":
            verified |= annotation["message"] == f"{name}: exact size and recorded MD5 match."
        elif annotation["title"] == "Hardware evidence":
            item = json.loads(annotation["message"])
            if item["image"] != name or item["section"] not in SECTIONS or item["section"] in legacy:
                raise ValueError("Unexpected or duplicate legacy evidence")
            legacy[item["section"]] = item["evidence"]
        elif annotation["title"] == "Hardware evidence chunk":
            item = json.loads(annotation["message"])
            if item["image"] != name or item["section"] not in SECTIONS:
                raise ValueError("Unexpected evidence image/section")
            if (type(item["parts"]) is not int or type(item["part"]) is not int
                    or not 1 <= item["parts"] <= 32 or not 0 <= item["part"] < item["parts"]
                    or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
                raise ValueError("Invalid evidence framing")
            groups.setdefault(item["section"], []).append(item)
    result = dict(legacy)
    for section, pieces in groups.items():
        if section in result:
            raise ValueError("Mixed evidence formats for a section")
        pieces.sort(key=lambda piece: piece["part"])
        if (len(pieces) != pieces[0]["parts"]
                or [p["part"] for p in pieces] != list(range(len(pieces)))
                or len({(p["parts"], p["sha256"]) for p in pieces}) != 1):
            raise ValueError("Incomplete or duplicate evidence chunks")
        raw = b"".join(base64.b64decode(p["data"], validate=True) for p in pieces)
        if len(raw) > 55000 or hashlib.sha256(raw).hexdigest() != pieces[0]["sha256"]:
            raise ValueError("Evidence checksum/size mismatch")
        result[section] = json.loads(raw)
    if not verified or set(result) != SECTIONS:
        raise ValueError("No complete, download-verified hardware evidence")
    return result


def collect(repo, branch, runs):
    records = {}
    for name, run_id in runs.items():
        run = api(repo, f"actions/runs/{run_id}")
        if run["conclusion"] != "success" or run["head_branch"] != branch:
            raise ValueError("Run did not succeed on the expected branch")
        jobs = api(repo, f"actions/runs/{run_id}/jobs?per_page=100")["jobs"]
        job = next(j for j in jobs if j["name"] == "public-intake")
        required = ("Download and verify temporarily public image", "Inspect verified image without mounting")
        steps = {s["name"]: s["conclusion"] for s in job["steps"]}
        if job["conclusion"] != "success" or any(steps.get(s) != "success" for s in required):
            raise ValueError("Download/inspection steps did not succeed")
        annotations = api(repo, f"check-runs/{job['id']}/annotations?per_page=100")
        if len(annotations) >= 100:
            raise ValueError("Annotation pagination required; refusing incomplete collection")
        records[name] = {"run_id": run_id, "source_commit": run["head_sha"],
                         "run_url": run["html_url"], "download_verified": True,
                         "evidence": reassemble(annotations, name)}
    return {"scope": "Static hardware evidence only; no OS build or hardware functionality claim",
            "raw_images_retained": False, "images": records}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default="amirmasoud15/3")
    parser.add_argument("--branch", default="arena/f2a80eb2-3")
    parser.add_argument("--run", action="append", required=True, help="image.img=RUN_ID; repeat four times")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
        raise SystemExit("Invalid repository")
    runs = {}
    for value in args.run:
        name, sep, run_id = value.partition("=")
        if not sep or name not in NAMES or name in runs or not run_id.isdigit():
            raise SystemExit("Invalid or duplicate image/run mapping")
        runs[name] = int(run_id)
    if set(runs) != NAMES:
        raise SystemExit("Provide exactly four system/vendor/odm/product runs")
    result = collect(args.repo, args.branch, runs)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print("Four complete, verified hardware evidence records collected; no raw images downloaded.")

"""CyberShield customer agent CLI. Use a short-lived enrollment token from an admin."""
from __future__ import annotations
import argparse, hashlib, json, shutil
from pathlib import Path
import httpx
from backend.agent.protocol import generate_agent_keypair
from backend.agent.storage import APP_DIR, save_config, store_private_key, load_config
from backend.agent.client import AgentClient, AGENT_VERSION
from backend.agent.policy import validate_control_plane_url


def enroll(args):
    try:
        base = validate_control_plane_url(args.control_plane)
    except ValueError as exc:
        raise SystemExit(f"Refusing control-plane URL: {exc}") from exc
    private, public = generate_agent_keypair()
    with httpx.Client(timeout=15, verify=True, follow_redirects=False, trust_env=False) as client:
        response = client.post(base + "/api/agents/enroll", json={"token": args.token,
            "name": args.name, "public_key": public})
        response.raise_for_status()
        enrolled = response.json()
        pin = client.get(base + "/api/agents/signing-key").raise_for_status().json()["public_key"]
    store_private_key(enrolled["agent_id"], private)
    data_dir = str((APP_DIR / "data").resolve())
    save_config({"control_plane_url": base, "agent_id": enrolled["agent_id"],
                 "organization_id": enrolled["organization_id"], "data_dir": data_dir,
                 "agent_version": AGENT_VERSION, "signing_key_pin": pin})
    print(json.dumps({"agent_id": enrolled["agent_id"], "organization_id": enrolled["organization_id"],
                      "status": "enrolled", "private_key_storage": "OS credential store",
                      "signing_key_fingerprint": fingerprint(pin)}, indent=2))


def fingerprint(public_key_b64: str) -> str:
    digest = hashlib.sha256(public_key_b64.encode()).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def repin(args):
    cfg = load_config()
    base = validate_control_plane_url(cfg["control_plane_url"])
    with httpx.Client(timeout=15, verify=True, follow_redirects=False, trust_env=False) as client:
        current = client.get(base + "/api/agents/signing-key").raise_for_status().json()["public_key"]
    print(f"Control-plane signing key fingerprint: {fingerprint(current)}")
    if not args.yes:
        raise SystemExit("Verify this fingerprint with your administrator, then re-run with --yes to pin it.")
    cfg["signing_key_pin"] = current
    save_config(cfg)
    print("Signing key pinned.")


def stage(args):
    cfg = load_config()
    if args.directory:
        return stage_directory(cfg, args)
    source = Path(args.file).expanduser().resolve(strict=True)
    if not source.is_file() or source.stat().st_size > 10 * 1024 * 1024:
        raise SystemExit("Input must be a regular file no larger than 10 MiB")
    target = Path(cfg["data_dir"]) / "inputs" / f"{args.job_id}.input"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    if target.stat().st_size != source.stat().st_size:
        target.unlink(missing_ok=True)
        raise SystemExit("Input staging verification failed")
    print(f"Staged {source.name} for job {args.job_id}; contents remain on this machine.")


def stage_directory(cfg, args):
    source = Path(args.directory).expanduser().resolve(strict=True)
    if not source.is_dir():
        raise SystemExit("--directory must be a directory")
    target = Path(cfg["data_dir"]) / "inputs" / f"{args.job_id}.dir"
    target.parent.mkdir(parents=True, exist_ok=True)
    copied = 0
    for path in sorted(source.rglob("*.py")):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            continue
        if copied >= 250:
            break
        dest = target / path.relative_to(source)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
        copied += 1
    print(f"Staged {copied} Python file(s) for job {args.job_id}; contents remain on this machine.")


def run(args):
    client = AgentClient()
    if args.once:
        client.heartbeat()
        print("Job processed" if client.poll_once() else "No pending jobs")
    else:
        print("CyberShield agent running; press Ctrl+C to stop.")
        client.run_forever(args.poll_seconds)


def status(_args):
    cfg = load_config()
    print(json.dumps({"agent_id": cfg["agent_id"], "organization_id": cfg["organization_id"],
                      "control_plane_url": cfg["control_plane_url"], "data_dir": cfg["data_dir"],
                      "private_key": "OS credential store"}, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="cybershield-agent")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("enroll"); p.add_argument("--control-plane", required=True); p.add_argument("--token", required=True); p.add_argument("--name", required=True); p.set_defaults(func=enroll)
    p = sub.add_parser("stage"); p.add_argument("--job-id", required=True)
    g = p.add_mutually_exclusive_group(required=True); g.add_argument("--file"); g.add_argument("--directory"); p.set_defaults(func=stage)
    p = sub.add_parser("repin"); p.add_argument("--yes", action="store_true"); p.set_defaults(func=repin)
    p = sub.add_parser("run"); p.add_argument("--once", action="store_true"); p.add_argument("--poll-seconds", type=int, default=5); p.set_defaults(func=run)
    p = sub.add_parser("status"); p.set_defaults(func=status)
    args = parser.parse_args(argv)
    if getattr(args, "poll_seconds", 5) < 5 or getattr(args, "poll_seconds", 5) > 300:
        parser.error("--poll-seconds must be between 5 and 300")
    args.func(args)

if __name__ == "__main__":
    main()

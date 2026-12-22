#!/usr/bin/env python3
"""Check independent Cargo consumers of jade-waz. No publication or tag writes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import tomllib

HOST = Path(__file__).resolve().parents[1]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"


def snapshot(repo, destination):
    """Stage tracked release inputs, including pending edits, outside ancestor Cargo patches."""
    for raw in subprocess.check_output(["git", "ls-files", "-z"], cwd=repo).split(b"\0"):
        if not raw:
            continue
        path = Path(os.fsdecode(raw))
        if path.parts[0] == "vendor":
            continue
        source = repo / path
        if not source.exists():
            continue
        if not source.is_file() or source.is_symlink():
            raise SystemExit(f"Expected regular release input: {source}")
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def verify_lock(original, candidate, version, local):
    def read(data):
        lock = tomllib.loads(data.decode())
        rows = [p for p in lock['package'] if p['name'] == 'jade-waz']
        if len(rows) != 1 or rows[0]['version'] != version:
            raise SystemExit(f"Expected a single jade-waz {version} entry")
        return lock, rows[0]
    before, old = read(original)
    after, new = read(candidate)
    if local:
        if "source" in new or "checksum" in new:
            raise SystemExit("Expected the unpacked local jade-waz crate")
    elif new.get("source") != CRATES_IO or len(new.get("checksum", "")) != 64:
        raise SystemExit("Expected the actual published jade-waz and its registry checksum")
    for package in [old, new]:
        package.pop("source", None)
        package.pop("checksum", None)
    if before != after:
        raise SystemExit("Unexpected dependency changes. Review the lockfiles separately.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True, help="Pishoo Registry checkout")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--crate", type=Path, help="rehearse with a locally packaged jade-waz .crate")
    mode.add_argument("--refresh-locks", action="store_true", help="after publication, adopt only the verified crates.io source and checksum")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--build", action="store_true", help="also build host and Registry release binaries")
    args = parser.parse_args()
    version = tomllib.loads((HOST / "Cargo.toml").read_text())["dependencies"]["jade-waz"]
    if not version.startswith("="):
        raise SystemExit("Pin jade-waz to an exact version")
    version = version[1:]
    with tempfile.TemporaryDirectory(prefix="waz-acceptance-") as tmp:
        root = Path(tmp)
        registry = args.registry.resolve()
        for repo in [HOST, registry]:
            snapshot(repo, root / repo.name)
            if tomllib.loads((root / repo.name / "Cargo.toml").read_text())["dependencies"]["jade-waz"] != "=" + version:
                raise SystemExit(f"jade-waz pin mismatch in {repo}")
        config = ["--offline"] if args.offline else []
        if args.crate:
            package = root / f"jade-waz-{version}"
            with tarfile.open(args.crate, "r:gz") as archive:
                for item in archive.getmembers():
                    if not item.isfile() or not item.name.startswith(package.name + "/") or ".." in Path(item.name).parts:
                        raise SystemExit("Unexpected member in local crate")
                archive.extractall(root, filter="data")
            identity = tomllib.loads((package / "Cargo.toml").read_text())["package"]
            if (identity["name"], identity["version"]) != ("jade-waz", version):
                raise SystemExit("Local crate identity mismatch")
            print("Local crate SHA-256", hashlib.sha256(args.crate.read_bytes()).hexdigest(), flush=True)
            config.extend(["--config", "patch.crates-io.jade-waz.path=" + json.dumps(str(package))])
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PISHOO_", "DHTTP_"))}
        env.setdefault("CARGO_TARGET_DIR", str(root / "target"))
        changes = []
        for repo, child in [(HOST, "."), (HOST, "tests/tools"), (registry, ".")]:
            directory = root / repo.name / child
            lock = directory / "Cargo.lock"
            original = lock.read_bytes()
            print("Checking", repo.name, child, flush=True)
            # Resolve a source change only in the staged copy. verify_lock
            # rejects any other dependency change before we build or write back.
            if args.refresh_locks or args.crate:
                subprocess.run(["cargo", "tree", "--depth", "0", *config], check=True, cwd=directory, env=env)
            tree = subprocess.check_output(
                ["cargo", "tree", "--locked", "--color", "never", "-i", "jade-waz",
                 "--depth", "1", *config],
                text=True, cwd=directory, env=env,
            )
            print(tree, end="", flush=True)
            expected = f"jade-waz v{version}"
            if args.crate:
                expected += f" ({package})"
            if not tree or tree.splitlines()[0] != expected:
                raise SystemExit(f"Unexpected jade-waz source in {repo / child}, expected {expected}")
            verify_lock(original, lock.read_bytes(), version, args.crate is not None)
            if args.refresh_locks:
                changes.append((repo / child / "Cargo.lock", original, lock.read_bytes()))
            if args.build:
                action = ["build", "--release", "--bins"] if child == "." else ["check", "--bins"]
                subprocess.run(["cargo", *action, "--locked", *config], check=True, cwd=directory, env=env)
        if any(path.read_bytes() != old for path, old, _ in changes):
            raise SystemExit("A lockfile changed during verification")
        for path, _, updated in changes:
            path.write_bytes(updated)
        print("Verified", "local package only" if args.crate else "crates.io release", version)


if __name__ == "__main__":
    main()

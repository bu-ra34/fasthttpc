"""``python -m fuzz [--seconds N] [--jobs N] [--slice N] [--dir KLASÖR] [hedef ...]``

Her süreç hedefleri sırayla ``--slice`` saniye çalıştırır. Bulgular ``KLASÖR/findings``,
tohumlar ``KLASÖR/corpus`` altına, koşulan süre ``KLASÖR/runs.jsonl`` dosyasına yazılır.
Bulgu varsa çıkış kodu 1'dir. ``--replay DOSYA hedef`` tek girdiyi çalıştırır.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
for _name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
    os.environ.pop(_name, None)
    os.environ.pop(_name.lower(), None)

from fuzz import engine, load_targets      # noqa: E402


def one(folder: Path, name: str, seconds: float, seed: int) -> None:
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    except (ImportError, ValueError, OSError):
        pass
    cover = engine.Coverage()
    stats = engine.fuzz(load_targets()[name], seconds, engine.Store(folder, name), seed, cover)
    with open(folder / "runs.jsonl", "a") as f:
        f.write(json.dumps(dict(stats, at=int(time.time()), lines=cover.total)) + "\n")


def worker(folder: Path, names: "list[str]", until: float, span: float, seed: int) -> None:
    turn = seed
    while (left := until - time.time()) > 1:
        name = names[turn % len(names)]
        p = multiprocessing.get_context("spawn").Process(target=one, args=(folder, name, min(span, left), turn * 1009 + int(until)))
        p.start()
        p.join(min(span, left) + 120)
        if p.is_alive() or p.exitcode:                  # takıldı ya da çöktü: o da bulgudur
            p.kill()
            out = folder / "findings" / name
            out.mkdir(parents=True, exist_ok=True)
            (out / f"process-{p.exitcode}-{int(time.time())}").write_text("the fuzzing process died or hung\n")
        turn += 1


def main() -> int:
    a = argparse.ArgumentParser(prog="python -m fuzz")
    a.add_argument("--seconds", type=float, default=60)
    a.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    a.add_argument("--slice", type=float, default=60)
    a.add_argument("--dir", type=Path, default=ROOT / ".fuzz")
    a.add_argument("--replay", type=Path)
    a.add_argument("targets", nargs="*")
    o = a.parse_args()
    known = load_targets()
    names = o.targets or list(known)
    for n in names:
        if n not in known:
            a.error(f"unknown target {n}; known: {', '.join(known)}")
    if o.replay:
        t = known[names[0]]
        t.setup()
        hint, e = engine.execute(t, o.replay.read_bytes())
        if e is not None:
            raise e
        print(hint)
        return 0
    o.dir.mkdir(parents=True, exist_ok=True)
    log = o.dir / "runs.jsonl"
    before = len(log.read_text().splitlines()) if log.exists() else 0
    until = time.time() + o.seconds
    jobs = [multiprocessing.get_context("spawn").Process(target=worker, args=(o.dir, names, until, o.slice,
                                                                              i * len(names) // o.jobs))
            for i in range(o.jobs)]
    for j in jobs:
        j.start()
    for j in jobs:
        j.join()
    total: "dict[str, list[float]]" = {}
    for line in log.read_text().splitlines()[before:]:
        r = json.loads(line)
        t3 = total.setdefault(r["target"], [0, 0, 0])
        t3[0] += r["runs"]
        t3[1] += r["cpu"]
        t3[2] = max(t3[2], r["corpus"])
    for name, (runs, cpu, corpus) in sorted(total.items()):
        print(f"{name:12} {int(runs):>10} inputs {cpu:>8.0f} CPU s  corpus {int(corpus)}")
    found = sorted(str(p.relative_to(o.dir)) for p in (o.dir / "findings").glob("*/*"))
    print("\n".join(["findings:", *found]) if found else "no findings")
    return bool(found)

"""Small synthetic benchmark; never points at a production mount."""

from pathlib import Path
import resource
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from nas_indexer.index import scan


ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
        base = Path(temporary)
        source, vault, state_dir = base / "source", base / "vault", base / "state"
        source.mkdir(); vault.mkdir(mode=0o700); state_dir.mkdir(mode=0o700)
        for index in range(100):
            target = source / ("nested" if index % 2 else "")
            target.mkdir(exist_ok=True)
            (target / f"document-{index:03d}.txt").write_text(f"synthetic document {index}\n", encoding="utf-8")
        state = state_dir / "index.sqlite3"
        started = time.perf_counter(); scan(source, vault, state, 1024 * 1024); initial = time.perf_counter() - started
        started = time.perf_counter(); scan(source, vault, state, 1024 * 1024); unchanged = time.perf_counter() - started
        usage = resource.getrusage(resource.RUSAGE_SELF)
        print(f"files=100 initial_seconds={initial:.6f} unchanged_seconds={unchanged:.6f} max_rss_kib={usage.ru_maxrss}")


if __name__ == "__main__":
    main()

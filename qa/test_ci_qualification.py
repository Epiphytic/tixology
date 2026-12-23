"""Check the qualification snapshot includes all CLI path dependencies."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from ci_qualification import extract_inputs


class Snapshot(unittest.TestCase):
    def test_current_cli_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            extract_inputs(root, "HEAD")
            subprocess.run(["cargo", "metadata", "--locked", "--offline", "--no-deps",
                            "--format-version=1", "--manifest-path", "crates/cli/Cargo.toml"],
                           cwd=root, check=True, stdout=subprocess.DEVNULL)
            # No dependency resolution or network access is needed to check path crates.
            import tomllib
            pending = [root / "crates/cli"]
            seen = set()
            while pending:
                crate = pending.pop().resolve()
                if crate in seen:
                    continue
                seen.add(crate)
                manifest = tomllib.loads((crate / "Cargo.toml").read_text())
                for section in [manifest, *manifest.get("target", {}).values()]:
                    for kind in ("dependencies", "build-dependencies"):
                        for dep in section.get(kind, {}).values():
                            if isinstance(dep, dict) and "path" in dep:
                                pending.append(crate / dep["path"])


if __name__ == "__main__":
    unittest.main()

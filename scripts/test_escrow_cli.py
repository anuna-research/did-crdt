"""Exercise the offline controller workflow with independent CLI processes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/debug/did-crdt-escrow").resolve()
    with tempfile.TemporaryDirectory() as folder:
        def run(*args, seed=b"", conflict=False):
            result = subprocess.run([binary, *args], cwd=folder, input=seed, capture_output=True)
            if conflict:
                assert result.returncode and b"already consumed" in result.stderr, result.stderr
                return None
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)

        def save(name, data):
            Path(folder, name).write_text(json.dumps(data))

        alice, bob = os.urandom(32), os.urandom(32)
        start = run("init", seed=alice)
        save("start", start)
        did = start["genesis"]["did"]
        destination = did + "#bob"
        save("add", {
            "type": "add_verification_method",
            "id": destination,
            "public_key_multibase": run("key", "ml-dsa-87", seed=bob),
            "suite_type": "ML-DSA-87",
        })
        save("rotate", {"type": "rotate_key", "seq": 1, "key_ref": destination})
        save("burn", {"type": "deactivate"})

        def issue(src, op, time, seed, conflict=False):
            return run("issue", did, src, ".", str(time), op, "ml-dsa-87", seed=seed, conflict=conflict)

        both = issue("start", "add", 1, alice)
        save("both", both)
        # ML-DSA signatures can differ on retry. Verify both signed histories
        # independently and compare the committed delta and resolved state.
        save("retry", issue("start", "add", 1, alice))
        assert run("resolve", did, "both") == run("resolve", did, "retry")
        save("rotated", issue("both", "rotate", 2, alice))
        issue("both", "burn", 2, alice, conflict=True)
        save("heads", run("resolve", did, "both")["frontier"])
        changes = run("export", did, "rotated", "heads")
        assert len(changes["deltas"]) == 1
        save("changes", changes)
        save("synced", run("sync", did, "both", "changes"))
        assert run("resolve", did, "synced")["controller"] == destination
        save("end", issue("synced", "burn", 3, bob))
        assert run("resolve", did, "end")["resolution"]["didDocumentMetadata"]["deactivated"]
        print(f"{did} transferred to Bob, synced and deactivated. Conflicting spend refused.")


if __name__ == "__main__":
    main()

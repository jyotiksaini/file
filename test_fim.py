import os, json, shutil, tempfile, unittest
from file_integrity_monitor import compute_hash, scan_directory, save_baseline, load_baseline

class TestFIM(unittest.TestCase):

    def setUp(self):
        """Create a fresh temp directory with test files before each test."""
        self.test_dir = tempfile.mkdtemp()
        self.baseline = os.path.join(self.test_dir, "baseline.json")
        # Create some files
        self._write("file1.txt", "Hello World")
        self._write("file2.txt", "Secret data")
        os.makedirs(os.path.join(self.test_dir, "sub"), exist_ok=True)
        self._write("sub/file3.txt", "Nested")

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def _write(self, rel_path, content):
        path = os.path.join(self.test_dir, rel_path)
        with open(path, "w") as f:
            f.write(content)

    # ── Hashing ──────────────────────────────────────────
    def test_hash_sha256_consistency(self):
        path = os.path.join(self.test_dir, "file1.txt")
        self.assertEqual(compute_hash(path, "sha256"), compute_hash(path, "sha256"))

    def test_hash_changes_on_content_change(self):
        path = os.path.join(self.test_dir, "file1.txt")
        h1 = compute_hash(path, "sha256")
        self._write("file1.txt", "Different content")
        h2 = compute_hash(path, "sha256")
        self.assertNotEqual(h1, h2)

    def test_hash_algorithms(self):
        path = os.path.join(self.test_dir, "file1.txt")
        hashes = {algo: compute_hash(path, algo) for algo in ["md5", "sha1", "sha256"]}
        # All should return a value and all should be different lengths
        self.assertEqual(len(hashes["md5"]),    32)
        self.assertEqual(len(hashes["sha1"]),   40)
        self.assertEqual(len(hashes["sha256"]), 64)

    def test_hash_missing_file_returns_none(self):
        self.assertIsNone(compute_hash("/no/such/file.txt", "sha256"))

    # ── Scanning ─────────────────────────────────────────
    def test_scan_finds_all_files(self):
        snapshot = scan_directory(self.test_dir, "sha256")
        self.assertEqual(len(snapshot), 3)

    def test_scan_uses_relative_paths(self):
        snapshot = scan_directory(self.test_dir, "sha256")
        for key in snapshot:
            self.assertFalse(os.path.isabs(key), f"Expected relative path, got: {key}")

    def test_scan_invalid_directory_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_directory("/no/such/dir", "sha256")

    # ── Baseline save / load ──────────────────────────────
    def test_save_and_load_roundtrip(self):
        snapshot = scan_directory(self.test_dir, "sha256")
        save_baseline(snapshot, self.test_dir, "sha256", self.baseline)
        payload = load_baseline(self.baseline)
        self.assertEqual(payload["files"], snapshot)
        self.assertEqual(payload["meta"]["algorithm"], "sha256")

    def test_load_missing_baseline_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_baseline("/no/such/baseline.json")

    def test_load_corrupted_baseline_raises(self):
        with open(self.baseline, "w") as f:
            f.write("not valid json{{{")
        with self.assertRaises(ValueError):
            load_baseline(self.baseline)

    # ── Change detection logic ────────────────────────────
    def test_detects_modified_file(self):
        baseline = scan_directory(self.test_dir, "sha256")
        self._write("file1.txt", "Tampered!")
        current = scan_directory(self.test_dir, "sha256")
        modified = [p for p in baseline if p in current and baseline[p]["hash"] != current[p]["hash"]]
        self.assertIn("file1.txt", modified)

    def test_detects_new_file(self):
        baseline = scan_directory(self.test_dir, "sha256")
        self._write("new_file.txt", "brand new")
        current = scan_directory(self.test_dir, "sha256")
        new_files = set(current) - set(baseline)
        self.assertIn("new_file.txt", new_files)

    def test_detects_deleted_file(self):
        baseline = scan_directory(self.test_dir, "sha256")
        os.remove(os.path.join(self.test_dir, "file2.txt"))
        current = scan_directory(self.test_dir, "sha256")
        deleted = set(baseline) - set(current)
        self.assertIn("file2.txt", deleted)

    def test_no_changes_detected_on_clean_run(self):
        baseline = scan_directory(self.test_dir, "sha256")
        current  = scan_directory(self.test_dir, "sha256")
        modified  = [p for p in baseline if p in current and baseline[p]["hash"] != current[p]["hash"]]
        new_files = set(current) - set(baseline)
        deleted   = set(baseline) - set(current)
        self.assertEqual(len(modified) + len(new_files) + len(deleted), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
from pathlib import Path


def test_scanner_module_never_uses_shell_true():
    source = Path("src/repo_safety_scanner/scanner.py").read_text()

    assert "shell=True" not in source
    assert "shell=False" in source

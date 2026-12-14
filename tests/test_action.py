import os
import subprocess
from pathlib import Path

ACTION = Path(__file__).resolve().parent.parent / "action" / "classify.sh"


def test_the_action_refuses_to_carry_readings_from_the_file_it_scans_into(tmp_path: Path) -> None:
    (tmp_path / "source").mkdir()
    (tmp_path / "license-evidence.json").write_text("{}\n", encoding="utf-8")
    inputs = {
        "GITHUB_WORKSPACE": str(tmp_path),
        "INPUT_PATH": "source",
        "INPUT_EVIDENCE": "license-evidence.json",
        "INPUT_DETERMINATION": "license-determination.json",
        "INPUT_READINGS_FROM": "source/../license-evidence.json",
        "INPUT_CORE": "",
        "INPUT_SCANCODE": "",
        "INPUT_LICENSEE": "",
        "INPUT_RULESET": "",
    }
    result = subprocess.run(
        ["bash", str(ACTION)], env={**os.environ, **inputs}, capture_output=True, text=True, check=False
    )
    assert result.returncode == 1
    assert "names the file that the scan writes the evidence to" in result.stdout

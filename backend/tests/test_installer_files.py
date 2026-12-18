"""The installer script and the workflow that builds it must agree with the rest of the project."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ISS = (ROOT / "installer.iss").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/desktop-windows.yml").read_text(encoding="utf-8")
LAUNCHER = (ROOT / "desktop/cybershield_desktop.py").read_text(encoding="utf-8")


def test_installer_files_it_names_exist_and_it_installs_per_user():
    assert (ROOT / "LICENSE").exists() and (ROOT / "desktop" / "cybershield.ico").exists()
    assert "LicenseFile=LICENSE" in ISS and "SetupIconFile=desktop\\cybershield.ico" in ISS
    assert "PrivilegesRequired=lowest" in ISS and "OutputBaseFilename=CyberShield-Setup" in ISS
    assert 'Source: "dist\\CyberShield\\*"' in ISS


def test_installer_has_a_fixed_app_id_so_upgrades_replace_the_old_install():
    match = re.search(r"AppId=\{\{([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})\}", ISS)
    assert match, "AppId must be a GUID"


def test_uninstaller_keeps_user_data_by_default_and_points_at_the_real_data_folder():
    assert "MB_DEFBUTTON2" in ISS  # the default answer is No, which is also what a silent uninstall gets
    assert "{localappdata}\\CyberShield" in ISS
    assert 'Path(os.getenv("LOCALAPPDATA"' in LAUNCHER and 'APP_NAME = "CyberShield"' in LAUNCHER


def test_workflow_publishes_the_zip_before_building_and_testing_the_installer():
    order = [WORKFLOW.index(x) for x in ("files: dist/CyberShield-Windows.zip", "Build the installer",
                                         "Install, self-test and uninstall", "files: dist/CyberShield-Setup.exe")]
    assert order == sorted(order)
    assert "/DAppVersion=" in WORKFLOW and "/VERYSILENT" in WORKFLOW and "unins000.exe" in WORKFLOW
    assert "--selftest" in WORKFLOW.split("Install, self-test and uninstall")[1]

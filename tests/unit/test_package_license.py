import io
import tarfile
import warnings
import zipfile

import pytest
from tools.check_package_license import check_license

LICENSE = b"Original license\n"
WHEEL_NAME = "azazel_boot-0.0.0-py3-none-any.whl"
SDIST_NAME = "azazel_boot-0.0.0.tar.gz"
WHEEL_LICENSE = "azazel_boot-0.0.0.dist-info/licenses/LICENSE"
SDIST_LICENSE = "azazel_boot-0.0.0/LICENSE"


def license_members(expected_path, case):
    if case == "missing":
        return []
    if case == "changed":
        return [(expected_path, b"Changed license\n")]
    if case == "duplicate":
        return [(expected_path, LICENSE), (expected_path, LICENSE)]
    if case == "wrong_path":
        return [(f"unexpected/{expected_path}", LICENSE)]
    assert case == "valid"
    return [(expected_path, LICENSE)]


def write_distributions(directory, *, wheel_case="valid", sdist_case="valid"):
    with zipfile.ZipFile(directory / WHEEL_NAME, "w") as wheel:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            for name, content in license_members(WHEEL_LICENSE, wheel_case):
                wheel.writestr(name, content)
    with tarfile.open(directory / SDIST_NAME, "w:gz") as sdist:
        for name, content in license_members(SDIST_LICENSE, sdist_case):
            member = tarfile.TarInfo(name)
            member.size = len(content)
            sdist.addfile(member, io.BytesIO(content))


def test_accepts_original_license_at_expected_paths(tmp_path):
    write_distributions(tmp_path)

    check_license(tmp_path, LICENSE)


@pytest.mark.parametrize("case", ["missing", "changed", "duplicate", "wrong_path"])
def test_rejects_invalid_wheel_license(tmp_path, case):
    write_distributions(tmp_path, wheel_case=case)

    with pytest.raises(ValueError, match=r"\.whl: .*project license"):
        check_license(tmp_path, LICENSE)


@pytest.mark.parametrize("case", ["missing", "changed", "duplicate", "wrong_path"])
def test_rejects_invalid_sdist_license(tmp_path, case):
    write_distributions(tmp_path, sdist_case=case)

    with pytest.raises(ValueError, match=r"\.tar\.gz: .*project license"):
        check_license(tmp_path, LICENSE)

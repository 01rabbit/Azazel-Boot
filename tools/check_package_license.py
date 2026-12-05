"""Verify the project's original license in both built distributions."""

import argparse
import tarfile
import zipfile
from pathlib import Path


def check_license(directory: Path, original: bytes) -> None:
    (wheel,) = directory.glob("*.whl")
    (sdist,) = directory.glob("*.tar.gz")
    with zipfile.ZipFile(wheel) as archive:
        distribution, version, _tags = wheel.name.split("-", 2)
        path = f"{distribution}-{version}.dist-info/licenses/LICENSE"
        if archive.namelist().count(path) != 1 or archive.read(path) != original:
            raise ValueError(f"{wheel.name}: missing or changed project license")
    with tarfile.open(sdist) as archive:
        path = sdist.name.removesuffix(".tar.gz") + "/LICENSE"
        matching = [member for member in archive if member.name == path]
        if len(matching) != 1 or not matching[0].isfile():
            raise ValueError(f"{sdist.name}: missing project license")
        with archive.extractfile(matching[0]) as source:
            if source.read() != original:
                raise ValueError(f"{sdist.name}: changed project license")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    check_license(args.directory, (Path(__file__).resolve().parents[1] / "LICENSE").read_bytes())

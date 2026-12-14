import os
import stat
import zipfile
from pathlib import Path
from unittest import mock

import pytest

from unblob.output_archive import create_zip_archive


def test_archive_preserves_contents_and_links(tmp_path: Path):
    root = tmp_path / "firmware_extract"
    root.mkdir()
    (root / "empty").mkdir()
    executable = root / "program"
    executable.write_bytes(b"firmware contents\x00\xff")
    executable.chmod(0o751)
    os.utime(executable, (0, 0))
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("must not be archived")
    (root / "file-link").symlink_to("program")
    (root / "directory-link").symlink_to(outside, target_is_directory=True)
    (root / "dangling-link").symlink_to("missing")
    os.mkfifo(root / "fifo")

    output = tmp_path / "result.zip"
    create_zip_archive([root], output)

    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
        assert set(archive.namelist()) == {
            "firmware_extract/",
            "firmware_extract/empty/",
            "firmware_extract/program",
            "firmware_extract/file-link",
            "firmware_extract/directory-link",
            "firmware_extract/dangling-link",
            "firmware_extract/fifo",
        }
        assert archive.read("firmware_extract/program") == executable.read_bytes()
        program = archive.getinfo("firmware_extract/program")
        assert stat.S_IMODE(program.external_attr >> 16) == 0o751
        assert program.date_time[0] == 1980
        for name, target in [
            ("file-link", b"program"),
            ("directory-link", os.fsencode(outside)),
            ("dangling-link", b"missing"),
        ]:
            info = archive.getinfo(f"firmware_extract/{name}")
            assert stat.S_ISLNK(info.external_attr >> 16)
            assert archive.read(info) == target
        fifo = archive.getinfo("firmware_extract/fifo")
        assert stat.S_ISFIFO(fifo.external_attr >> 16)
        assert archive.read(fifo) == b""
    assert executable.is_file()


def test_archive_handles_distinct_carve_and_extract_roots(tmp_path: Path):
    roots = [tmp_path / "sample_carve", tmp_path / "sample_extract"]
    for root in roots:
        root.mkdir()
        (root / "data").write_text(root.name)
    output = tmp_path / "result.zip"
    create_zip_archive([*roots, roots[0]], output)
    with zipfile.ZipFile(output) as archive:
        assert len(archive.namelist()) == 4
        for root in roots:
            assert archive.read(f"{root.name}/data") == root.name.encode()


def test_archive_does_not_overwrite_existing_output(tmp_path: Path):
    root = tmp_path / "extract"
    root.mkdir()
    output = tmp_path / "result.zip"
    output.write_bytes(b"previous result")
    with pytest.raises(FileExistsError):
        create_zip_archive([root], output)
    assert output.read_bytes() == b"previous result"


def test_force_replaces_output_symlink_without_writing_target(tmp_path: Path):
    root = tmp_path / "extract"
    root.mkdir()
    target = tmp_path / "unrelated"
    target.write_bytes(b"unchanged")
    output = tmp_path / "result.zip"
    output.symlink_to(target)
    create_zip_archive([root], output, overwrite=True)
    assert not output.is_symlink()
    assert target.read_bytes() == b"unchanged"
    with zipfile.ZipFile(output) as archive:
        assert archive.namelist() == ["extract/"]


def test_archive_failure_preserves_old_output_and_cleans_temporary(tmp_path: Path):
    root = tmp_path / "extract"
    root.mkdir()
    (root / "file").write_text("data")
    output = tmp_path / "result.zip"
    output.write_bytes(b"previous result")
    with (
        mock.patch(
            "unblob.output_archive.shutil.copyfileobj", side_effect=OSError("disk full")
        ),
        pytest.raises(OSError, match="disk full"),
    ):
        create_zip_archive([root], output, overwrite=True)
    assert output.read_bytes() == b"previous result"
    assert not list(tmp_path.glob(".result.zip.*.tmp"))
    assert (root / "file").read_text() == "data"


def test_archive_rejects_symlink_root(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "extract"
    link.symlink_to(outside, target_is_directory=True)
    output = tmp_path / "result.zip"
    with pytest.raises(
        OSError, match=r"Not a directory|Too many levels of symbolic links"
    ):
        create_zip_archive([link], output)
    assert not output.exists()
    assert not list(tmp_path.glob(".result.zip.*.tmp"))


def test_archive_requires_output(tmp_path: Path):
    output = tmp_path / "result.zip"
    with pytest.raises(ValueError, match="No extracted output"):
        create_zip_archive([], output)
    assert not output.exists()

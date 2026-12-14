import os
import shutil
import stat
import tempfile
import time
import zipfile
from collections.abc import Iterable
from pathlib import Path


def check_archive_destination(archive_path: Path, *, overwrite: bool = False):
    """Reject existing outputs before starting an expensive extraction."""
    if archive_path.is_symlink() or archive_path.exists():
        if not overwrite:
            raise FileExistsError(f"ZIP output already exists: {archive_path}")
        if archive_path.is_dir() and not archive_path.is_symlink():
            raise IsADirectoryError(f"ZIP output is a directory: {archive_path}")


def _zip_info(name: str, metadata: os.stat_result) -> zipfile.ZipInfo:
    # ZIP timestamps have a limited range, unlike firmware filesystem timestamps.
    timestamp = min(max(metadata.st_mtime, 315532800), 4354819199)
    info = zipfile.ZipInfo(name, date_time=time.gmtime(timestamp)[:6])
    info.create_system = 3  # Unix: preserve file types and permission bits.
    info.external_attr = metadata.st_mode << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    if stat.S_ISDIR(metadata.st_mode):
        info.external_attr |= 0x10
    return info


def _write_tree(archive: zipfile.ZipFile, root: Path):
    # File descriptors and O_NOFOLLOW keep symlinks out of file reads, including
    # directory symlinks and dangling links commonly found in firmware rootfses.
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        archive.writestr(_zip_info(f"{root.name}/", os.fstat(root_fd)), b"")
        for directory, directories, files, directory_fd in os.fwalk(
            ".", dir_fd=root_fd, follow_symlinks=False
        ):
            directories.sort()
            for name in sorted(directories + files):
                relative = Path(root.name) / directory / name
                metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                mode = metadata.st_mode
                member_name = relative.as_posix()
                if stat.S_ISDIR(mode):
                    member_name += "/"
                info = _zip_info(member_name, metadata)
                if stat.S_ISREG(mode):
                    fd = os.open(
                        name,
                        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=directory_fd,
                    )
                    with os.fdopen(fd, "rb") as source:
                        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                            raise ValueError(
                                f"File type changed during archiving: {relative}"
                            )
                        info.file_size = os.fstat(source.fileno()).st_size
                        with archive.open(info, "w", force_zip64=True) as destination:
                            shutil.copyfileobj(source, destination)
                elif stat.S_ISLNK(mode):
                    target = os.readlink(name, dir_fd=directory_fd)
                    archive.writestr(info, os.fsencode(target))
                else:
                    # Directories and special files have no readable payload.
                    # In particular, never open a FIFO or a device for reading.
                    archive.writestr(info, b"")
    finally:
        os.close(root_fd)


def create_zip_archive(
    roots: Iterable[Path], archive_path: Path, *, overwrite: bool = False
):
    """Atomically archive extraction trees without following symbolic links.

    Regular file contents, empty directories, Unix mode bits and symlink targets
    are retained. Special files are represented by their mode bits with an empty
    payload; ZIP cannot reproduce device numbers, ownership or hardlink identity.
    """
    check_archive_destination(archive_path, overwrite=overwrite)
    roots = sorted(set(roots))
    if not roots:
        raise ValueError("No extracted output was produced; ZIP archive not created.")

    with tempfile.NamedTemporaryFile(
        prefix=f".{archive_path.name}.",
        suffix=".tmp",
        dir=archive_path.parent,
        delete=False,
    ) as temporary:
        temporary_path = Path(temporary.name)
    try:
        with zipfile.ZipFile(temporary_path, "w", allowZip64=True) as archive:
            for root in roots:
                _write_tree(archive, root)
        if overwrite:
            temporary_path.replace(archive_path)
        else:
            # Publish without a race that could overwrite an existing output.
            os.link(temporary_path, archive_path)
    finally:
        temporary_path.unlink(missing_ok=True)

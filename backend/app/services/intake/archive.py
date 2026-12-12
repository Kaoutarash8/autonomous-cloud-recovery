"""Extraction sûre d'une archive zip fournie par un utilisateur.

Une archive est une entrée non fiable. Sont refusés : chemins absolus ou
sortant du dossier cible (zip-slip), lettres de lecteur et flux NTFS,
noms réservés Windows, liens symboliques, archives chiffrées, trop de
fichiers, taille décompressée excessive (bombe de décompression).
La taille est vérifiée dans les en-têtes puis pendant l'écriture réelle,
car un en-tête peut mentir.
"""
import re
import shutil
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

_CHUNK = 64 * 1024
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_IGNORED_PARTS = {"__MACOSX"}
_IGNORED_FILES = {".DS_Store", "Thumbs.db"}


class ArchiveError(Exception):
    """Archive refusée. ``code`` est stable et exploitable par l'API."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Limits:
    max_files: int
    max_total_bytes: int


@dataclass(frozen=True)
class ExtractResult:
    file_count: int
    total_bytes: int
    stripped_prefix: str | None


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    return (info.external_attr >> 16) & 0o170000 == 0o120000


def _clean_parts(info: zipfile.ZipInfo) -> list[str]:
    name = info.filename.replace("\\", "/")
    if "\x00" in name:
        raise ArchiveError("unsafe_path", f"Invalid entry name: {info.filename!r}")
    if name.startswith("/") or _DRIVE_RE.match(name):
        raise ArchiveError("unsafe_path", f"Absolute path in archive: {info.filename!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    for part in parts:
        if part == "..":
            raise ArchiveError("unsafe_path", f"Path traversal in archive: {info.filename!r}")
        if ":" in part:
            raise ArchiveError("unsafe_path", f"Invalid character in entry: {info.filename!r}")
        if part != part.rstrip(". ") or part.split(".")[0].upper() in _WINDOWS_RESERVED:
            raise ArchiveError("unsafe_path", f"Reserved or invalid name: {info.filename!r}")
    return parts


def _is_ignored(parts: list[str]) -> bool:
    return bool(parts) and (
        any(p in _IGNORED_PARTS for p in parts) or parts[-1] in _IGNORED_FILES
    )


def extract_zip(zip_path: Path, dest: Path, limits: Limits) -> ExtractResult:
    """Extrait ``zip_path`` dans ``dest``. Lève ``ArchiveError`` si refusé.

    En cas d'erreur, l'appelant doit supprimer ``dest`` (contenu partiel).
    """
    if not zipfile.is_zipfile(zip_path):
        raise ArchiveError("not_a_zip", "The uploaded file is not a valid zip archive.")

    try:
        with zipfile.ZipFile(zip_path) as archive:
            return _extract(archive, Path(dest), limits)
    except ArchiveError:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError) as error:
        raise ArchiveError("not_a_zip", f"The archive is corrupt or unsupported: {error}") from error


def _extract(archive: zipfile.ZipFile, dest: Path, limits: Limits) -> ExtractResult:
    entries = []
    for info in archive.infolist():
        parts = _clean_parts(info)
        if not parts or _is_ignored(parts):
            continue
        if info.flag_bits & 0x1:
            raise ArchiveError("encrypted", "Encrypted archives are not supported.")
        if _is_symlink(info):
            raise ArchiveError("symlink", f"Symbolic links are not allowed: {info.filename!r}")
        entries.append((info, parts))

    files = [(i, p) for i, p in entries if not i.is_dir()]
    if not files:
        raise ArchiveError("empty", "The archive contains no files.")
    if len(files) > limits.max_files:
        raise ArchiveError(
            "too_many_files",
            f"The archive contains {len(files)} files; the limit is {limits.max_files}.",
        )
    if sum(i.file_size for i, _ in files) > limits.max_total_bytes:
        raise ArchiveError(
            "too_large",
            f"Extracted size exceeds the limit of {limits.max_total_bytes // (1024 * 1024)} MiB.",
        )

    # Un unique dossier racine (cas habituel d'un zip de dépôt) est retiré.
    tops = {parts[0] for _, parts in entries}
    strip = len(tops) == 1 and any(len(parts) > 1 for _, parts in entries)
    prefix = next(iter(tops)) if strip else None

    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    total = 0
    written = 0

    for info, parts in entries:
        rel = parts[1:] if strip else parts
        if not rel:
            continue
        target = root.joinpath(*rel)
        if not target.resolve().is_relative_to(root):
            raise ArchiveError("unsafe_path", f"Entry escapes the target folder: {info.filename!r}")

        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue

        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(info) as source, open(target, "wb") as out:
            while chunk := source.read(_CHUNK):
                total += len(chunk)
                if total > limits.max_total_bytes:
                    raise ArchiveError(
                        "too_large",
                        "Extracted size exceeds the limit while extracting.",
                    )
                out.write(chunk)
        written += 1

    return ExtractResult(file_count=written, total_bytes=total, stripped_prefix=prefix)


def remove_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)

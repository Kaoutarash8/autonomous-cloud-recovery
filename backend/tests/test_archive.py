import io
import zipfile

import pytest

from app.services.intake.archive import ArchiveError, Limits, extract_zip

LIMITS = Limits(max_files=100, max_total_bytes=1024 * 1024)


def make_zip(path, entries):
    """entries : {nom: contenu} ; un ZipInfo peut remplacer le nom."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return path


def code_of(zip_path, dest, limits=LIMITS):
    with pytest.raises(ArchiveError) as error:
        extract_zip(zip_path, dest, limits)
    return error.value.code


def test_extracts_files_and_counts(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"Dockerfile": "FROM python", "src/app.py": "print(1)"})
    result = extract_zip(z, tmp_path / "out", LIMITS)
    assert result.file_count == 2 and result.stripped_prefix is None
    assert (tmp_path / "out" / "src" / "app.py").read_text() == "print(1)"


def test_single_top_level_folder_is_stripped(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"repo-main/Dockerfile": "x", "repo-main/src/a.py": "y"})
    result = extract_zip(z, tmp_path / "out", LIMITS)
    assert result.stripped_prefix == "repo-main"
    assert (tmp_path / "out" / "Dockerfile").exists()


def test_single_file_at_root_is_not_stripped(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"Dockerfile": "x"})
    result = extract_zip(z, tmp_path / "out", LIMITS)
    assert result.stripped_prefix is None
    assert (tmp_path / "out" / "Dockerfile").exists()


def test_macos_junk_is_ignored(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"app.py": "x", "__MACOSX/._app.py": "junk", ".DS_Store": "j"})
    assert extract_zip(z, tmp_path / "out", LIMITS).file_count == 1


@pytest.mark.parametrize("name", [
    "../evil.txt", "a/../../evil.txt", "/etc/passwd", "C:/Windows/evil.txt",
    "..\\evil.txt", "a/b:stream.txt", "CON.txt", "dir/NUL", "trailing./x",
])
def test_unsafe_paths_are_rejected(tmp_path, name):
    z = make_zip(tmp_path / "a.zip", {"ok.txt": "x", name: "bad"})
    assert code_of(z, tmp_path / "out") == "unsafe_path"
    assert not (tmp_path / "evil.txt").exists()


def test_symlink_is_rejected(tmp_path):
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as archive:
        archive.writestr("ok.txt", "x")
        link = zipfile.ZipInfo("link")
        link.external_attr = 0o120777 << 16
        archive.writestr(link, "/etc/passwd")
    assert code_of(z, tmp_path / "out") == "symlink"


def test_encrypted_flag_is_rejected(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"a.txt": "x"})
    data = bytearray(z.read_bytes())
    data[data.find(b"PK\x01\x02") + 8] |= 0x1
    z.write_bytes(bytes(data))
    assert code_of(z, tmp_path / "out") == "encrypted"


def test_not_a_zip(tmp_path):
    f = tmp_path / "a.zip"
    f.write_bytes(b"this is not a zip")
    assert code_of(f, tmp_path / "out") == "not_a_zip"


def test_empty_archive(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"only_dir/": ""})
    assert code_of(z, tmp_path / "out") == "empty"


def test_too_many_files(tmp_path):
    z = make_zip(tmp_path / "a.zip", {f"f{i}.txt": "x" for i in range(5)})
    assert code_of(z, tmp_path / "out", Limits(max_files=4, max_total_bytes=10**6)) == "too_many_files"


def test_decompression_bomb_is_rejected_before_extraction(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"zeros.bin": b"\0" * (5 * 1024 * 1024)})
    assert z.stat().st_size < 100 * 1024
    assert code_of(z, tmp_path / "out") == "too_large"
    assert not (tmp_path / "out" / "zeros.bin").exists()

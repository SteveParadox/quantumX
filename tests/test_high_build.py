import io
import tarfile

import pytest

from tools.normalize_sdist import normalize


def test_sdist_metadata_normalization_preserves_content_and_reproducibility(tmp_path):
    paths = [tmp_path / "a.tar.gz", tmp_path / "b.tar.gz"]
    for index, path in enumerate(paths):
        with tarfile.open(path, "w:gz") as archive:
            member = tarfile.TarInfo("quantumx/module.py")
            member.mtime = 100 + index
            member.uid = index
            member.size = 7
            archive.addfile(member, io.BytesIO(b"content"))
        normalize(path, 50)
    assert paths[0].read_bytes() == paths[1].read_bytes()
    with tarfile.open(paths[0]) as archive:
        assert archive.extractfile("quantumx/module.py").read() == b"content"


def test_sdist_normalization_rejects_links_and_traversal(tmp_path):
    path = tmp_path / "invalid.tar.gz"
    for name, kind in [("../escape", tarfile.REGTYPE), ("package/link", tarfile.SYMTYPE)]:
        with tarfile.open(path, "w:gz") as archive:
            member = tarfile.TarInfo(name)
            member.type = kind
            archive.addfile(member)
        with pytest.raises(ValueError):
            normalize(path, 50)

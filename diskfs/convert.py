"""Copy an offline, checkpointed legacy volume into a new sparse DiskFS image."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from diskfs.image import PAGE, VOLUME_VERSION, connect, data_offset


def convert(source, target):
    if target.exists():
        raise FileExistsError(target)
    if source in target.parents:
        raise ValueError("choose a destination outside the source volume")
    for name in ("meta.sqlite-wal", "meta.sqlite-journal"):
        sidecar = source / name
        if sidecar.exists() and sidecar.stat().st_size:
            raise ValueError("checkpoint and close the old volume before converting")
    uri = (source / "meta.sqlite").as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as old, (source / "data.img").open("rb") as data:
        meta = dict(old.execute("SELECT key, value FROM meta"))
        if meta.get("version") != VOLUME_VERSION or meta.get("page_size") != PAGE:
            raise ValueError("unsupported legacy DiskFS format")
        # Publish only a completed image. link() also refuses a concurrent creator.
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            image = Path(tmp) / "image"
            fd, db = connect(image, False)
            try:
                old.backup(db)
                for page, in old.execute("SELECT dev_page FROM extents ORDER BY dev_page"):
                    block = os.pread(data.fileno(), PAGE, page * PAGE)
                    if len(block) != PAGE or os.pwrite(fd, block, data_offset(page)) != PAGE:
                        raise OSError(f"incomplete DiskFS page {page}")
                os.fsync(fd)
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            finally:
                db.close()
                os.close(fd)
            fd, db = connect(image, True)
            try:
                meta = dict(db.execute("SELECT key, value FROM meta"))
                if meta.get("version") != VOLUME_VERSION or meta.get("page_size") != PAGE:
                    raise ValueError("converted image has the wrong format")
                if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise ValueError("metadata integrity check failed")
            finally:
                db.close()
                os.close(fd)
            os.link(image, target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    try:
        convert(args.source.resolve(), args.target.absolute())
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(str(error))

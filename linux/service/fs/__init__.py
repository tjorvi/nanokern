"""Filesystems: descriptors, the mount table, host, image, overlay, tmpfs and DiskFS
backends, /proc, file locks, and the bridges to the EL0 VFS and disk worker."""
import sys
from pathlib import Path

# The DiskFS image format belongs to the storage system: import it as
# diskfs.image from the repository root.
_ROOT = str(Path(__file__).resolve().parents[3])
if _ROOT not in sys.path:
    sys.path.append(_ROOT)

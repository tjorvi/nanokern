"""Read-only filesystem tree loaded directly from an OCI or Docker image.

Supports:
  - OCI image layout directories (oci-layout + index.json + blobs/)
  - Classic Docker save directories (manifest.json + layer tarballs)
  - Unpacked or packed (.tar) archives of either layout

Layers are scanned bottom to top, applying OCI whiteouts (.wh.<name> and
.wh..wh..opq) and hardlinks. Regular file bytes are spooled sequentially into
an unlinked temporary file so large images stay in the OS page cache rather
than Python heap memory.
"""
import io
import json
import os
import stat
import tarfile
import tempfile

try:
    from compression import zstd as _zstd
except ImportError:
    _zstd = None

IMAGE_DEV = 0x4E414E4F  # Distinct synthetic st_dev so image inodes never collide with host files.
WHITEOUT_PREFIX = ".wh."
OPAQUE_MARKER = ".wh..wh..opq"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}
MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


class ImageStat:
    """stat_result-compatible metadata for an ImageNode."""

    __slots__ = (
        "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
        "st_rdev", "st_size", "st_blksize", "st_blocks",
        "st_atime_ns", "st_mtime_ns", "st_ctime_ns",
    )

    def __init__(self, ino, mode, nlink, size, mtime_ns, rdev=0):
        self.st_dev = IMAGE_DEV
        self.st_ino = ino
        self.st_mode = mode
        self.st_nlink = nlink
        self.st_uid = 0
        self.st_gid = 0
        self.st_rdev = rdev
        self.st_size = size
        self.st_blksize = 4096
        self.st_blocks = (size + 511) // 512
        self.st_atime_ns = mtime_ns
        self.st_mtime_ns = mtime_ns
        self.st_ctime_ns = mtime_ns


class ImageNode:
    """One inode in the merged read-only image tree."""

    __slots__ = ("ino", "mode", "mtime_ns", "size", "offset", "target", "children", "nlink", "rdev", "layer")

    def __init__(self, ino, mode, mtime_ns=0, size=0, offset=0, target=None, rdev=0, layer=-1):
        self.ino = ino
        self.mode = mode
        self.mtime_ns = mtime_ns
        self.size = size
        self.offset = offset
        self.target = target
        self.children = {} if stat.S_ISDIR(mode) else None
        self.nlink = 2 if stat.S_ISDIR(mode) else 1
        self.rdev = rdev
        self.layer = layer

    def stat(self):
        return ImageStat(self.ino, self.mode, self.nlink, self.size, self.mtime_ns, self.rdev)


class _DirStore:
    """Reads files from an OCI or Docker layout directory."""

    def __init__(self, root):
        self.root = os.path.realpath(root)

    def exists(self, relpath):
        return os.path.isfile(os.path.join(self.root, relpath))

    def read_bytes(self, relpath):
        with open(os.path.join(self.root, relpath), "rb") as f:
            return f.read()

    def open_stream(self, relpath):
        return open(os.path.join(self.root, relpath), "rb")

    def close(self):
        pass


class _TarStore:
    """Reads files from a packed docker-save or OCI .tar archive."""

    def __init__(self, path):
        self.tar = tarfile.open(path, "r:*")
        self.members = {}
        for member in self.tar.getmembers():
            name = member.name.lstrip("./")
            if name:
                self.members[name] = member

    def exists(self, relpath):
        return relpath.lstrip("./") in self.members

    def read_bytes(self, relpath):
        member = self.members[relpath.lstrip("./")]
        stream = self.tar.extractfile(member)
        if stream is None:
            raise FileNotFoundError(relpath)
        return stream.read()

    def open_stream(self, relpath):
        member = self.members[relpath.lstrip("./")]
        stream = self.tar.extractfile(member)
        if stream is None:
            raise FileNotFoundError(relpath)
        return stream

    def close(self):
        self.tar.close()


def _blob_path(digest):
    algo, _, hexpart = digest.partition(":")
    if not algo or not hexpart or "/" in algo or "/" in hexpart or ".." in (algo, hexpart):
        raise ValueError(f"invalid digest: {digest}")
    return f"blobs/{algo}/{hexpart}"


def _pick_descriptor(manifests):
    """Selects the linux/arm64 manifest descriptor if available, else the first."""
    for desc in manifests:
        plat = desc.get("platform") or {}
        if plat.get("os") == "linux" and plat.get("architecture") == "arm64":
            return desc
    for desc in manifests:
        plat = desc.get("platform") or {}
        if plat.get("os") == "linux" and plat.get("architecture") == "aarch64":
            return desc
    # Skip attestation manifests if there is a real image manifest.
    for desc in manifests:
        annotations = desc.get("annotations") or {}
        if annotations.get("vnd.docker.reference.type") != "attestation-manifest":
            return desc
    return manifests[0] if manifests else None


def _oci_layers(store):
    """Returns ordered list of relative layer paths from an OCI index.json."""
    index = json.loads(store.read_bytes("index.json"))
    current = index
    for _ in range(8):
        if "layers" in current:
            return [_blob_path(layer["digest"]) for layer in current["layers"]]
        manifests = current.get("manifests")
        if not manifests:
            raise ValueError("OCI index has no manifests")
        desc = _pick_descriptor(manifests)
        if desc is None or "digest" not in desc:
            raise ValueError("OCI index has no usable manifest descriptor")
        current = json.loads(store.read_bytes(_blob_path(desc["digest"])))
    raise ValueError("OCI manifest nesting too deep")


def _docker_layers(store):
    """Returns ordered list of relative layer paths from classic Docker manifest.json."""
    manifests = json.loads(store.read_bytes("manifest.json"))
    if not isinstance(manifests, list) or not manifests:
        raise ValueError("Docker manifest.json is empty")
    layers = manifests[0].get("Layers")
    if not layers:
        raise ValueError("Docker manifest.json has no Layers")
    return list(layers)


def _open_layer_tar(stream):
    """Opens a tar stream, supporting uncompressed, gzip, bzip2, xz, and zstd."""
    head = stream.read(4)
    if hasattr(stream, "seek") and stream.seekable():
        stream.seek(0)
        raw = stream
    else:
        raw = io.BufferedReader(_PrefixStream(head, stream))
    if head == ZSTD_MAGIC:
        if _zstd is None:
            raise ValueError("zstd layer requires Python compression.zstd")
        return tarfile.open(fileobj=_zstd.ZstdFile(raw), mode="r|")
    return tarfile.open(fileobj=raw, mode="r|*")


class _PrefixStream(io.RawIOBase):
    """Prepends already-read magic bytes to a non-seekable stream."""

    def __init__(self, prefix, stream):
        self._prefix = memoryview(prefix)
        self._stream = stream

    def readable(self):
        return True

    def readinto(self, b):
        if self._prefix:
            n = min(len(b), len(self._prefix))
            b[:n] = self._prefix[:n]
            self._prefix = self._prefix[n:]
            return n
        data = self._stream.read(len(b))
        if not data:
            return 0
        b[:len(data)] = data
        return len(data)


def _split_tar_path(raw_name):
    parts = []
    for part in raw_name.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return parts


class Image:
    """Merged read-only filesystem tree from an OCI or Docker image."""

    def __init__(self, path):
        self.path = os.path.realpath(path)
        self._next_ino = 2
        self.root = ImageNode(1, stat.S_IFDIR | 0o755, layer=-1)
        fd, name = tempfile.mkstemp(prefix="nano-image-")
        os.unlink(name)
        self.blob_fd = fd
        self._blob_end = 0
        self._load()

    def _alloc_ino(self):
        ino = self._next_ino
        self._next_ino += 1
        return ino

    def _append_blob(self, stream):
        offset = self._blob_end
        total = 0
        while True:
            chunk = stream.read(1 << 18)
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                written = os.write(self.blob_fd, view)
                view = view[written:]
                total += written
        self._blob_end += total
        return offset, total

    def _ensure_dir(self, parts, layer_index):
        node = self.root
        for part in parts:
            child = node.children.get(part)
            if child is None or not stat.S_ISDIR(child.mode):
                child = ImageNode(self._alloc_ino(), stat.S_IFDIR | 0o755, layer=layer_index)
                node.children[part] = child
                node.nlink += 1
            node = child
        return node

    def _load(self):
        if os.path.isdir(self.path):
            store = _DirStore(self.path)
        elif os.path.isfile(self.path):
            store = _TarStore(self.path)
        else:
            raise FileNotFoundError(f"image path not found: {self.path}")
        try:
            if store.exists("index.json"):
                layers = _oci_layers(store)
            elif store.exists("manifest.json"):
                layers = _docker_layers(store)
            else:
                raise ValueError(f"not an OCI or Docker image (missing index.json and manifest.json): {self.path}")
            for layer_index, layer_path in enumerate(layers):
                with store.open_stream(layer_path) as stream:
                    self._apply_layer(stream, layer_index)
        finally:
            store.close()

    def _apply_layer(self, stream, layer_index):
        with _open_layer_tar(stream) as tar:
            for member in tar:
                parts = _split_tar_path(member.name)
                mtime_ns = int(member.mtime * 1_000_000_000)
                if not parts:
                    if member.isdir():
                        self.root.mode = stat.S_IFDIR | (member.mode & 0o7777)
                        self.root.mtime_ns = mtime_ns
                    continue
                parent = self._ensure_dir(parts[:-1], layer_index)
                name = parts[-1]
                if name == OPAQUE_MARKER:
                    parent.children = {k: v for k, v in parent.children.items() if v.layer == layer_index}
                    parent.nlink = 2 + sum(1 for v in parent.children.values() if stat.S_ISDIR(v.mode))
                    continue
                if name.startswith(WHITEOUT_PREFIX):
                    target = name[len(WHITEOUT_PREFIX):]
                    old = parent.children.get(target)
                    if old is not None and old.layer < layer_index:
                        del parent.children[target]
                        if stat.S_ISDIR(old.mode):
                            parent.nlink = max(2, parent.nlink - 1)
                    continue
                old = parent.children.get(name)
                if member.isdir():
                    if old is not None and stat.S_ISDIR(old.mode):
                        old.mode = stat.S_IFDIR | (member.mode & 0o7777)
                        old.mtime_ns = mtime_ns
                        old.layer = layer_index
                    else:
                        parent.children[name] = ImageNode(
                            self._alloc_ino(), stat.S_IFDIR | (member.mode & 0o7777),
                            mtime_ns=mtime_ns, layer=layer_index,
                        )
                        parent.nlink += 1
                elif member.isreg():
                    extracted = tar.extractfile(member)
                    offset, size = self._append_blob(extracted) if extracted is not None else (0, 0)
                    if old is not None and stat.S_ISDIR(old.mode):
                        parent.nlink = max(2, parent.nlink - 1)
                    parent.children[name] = ImageNode(
                        self._alloc_ino(), stat.S_IFREG | (member.mode & 0o7777),
                        mtime_ns=mtime_ns, size=size, offset=offset, layer=layer_index,
                    )
                elif member.issym():
                    target = member.linkname
                    if old is not None and stat.S_ISDIR(old.mode):
                        parent.nlink = max(2, parent.nlink - 1)
                    parent.children[name] = ImageNode(
                        self._alloc_ino(), stat.S_IFLNK | 0o777,
                        mtime_ns=mtime_ns, size=len(os.fsencode(target)), target=target, layer=layer_index,
                    )
                elif member.islnk():
                    target_parts = _split_tar_path(member.linkname)
                    target_node = self.lookup(target_parts)
                    if target_node is not None:
                        if old is not None and stat.S_ISDIR(old.mode):
                            parent.nlink = max(2, parent.nlink - 1)
                        target_node.nlink += 1
                        target_node.layer = layer_index
                        parent.children[name] = target_node
                elif member.isfifo():
                    if old is not None and stat.S_ISDIR(old.mode):
                        parent.nlink = max(2, parent.nlink - 1)
                    parent.children[name] = ImageNode(
                        self._alloc_ino(), stat.S_IFIFO | (member.mode & 0o7777),
                        mtime_ns=mtime_ns, layer=layer_index,
                    )
                elif member.ischr() or member.isblk():
                    if old is not None and stat.S_ISDIR(old.mode):
                        parent.nlink = max(2, parent.nlink - 1)
                    kind = stat.S_IFCHR if member.ischr() else stat.S_IFBLK
                    rdev = os.makedev(member.devmajor, member.devminor)
                    parent.children[name] = ImageNode(
                        self._alloc_ino(), kind | (member.mode & 0o7777),
                        mtime_ns=mtime_ns, rdev=rdev, layer=layer_index,
                    )

    def lookup(self, parts):
        """Returns the ImageNode at parts without following symlinks, or None."""
        node = self.root
        for part in parts:
            if node.children is None:
                return None
            node = node.children.get(part)
            if node is None:
                return None
        return node

    def read(self, node, offset, length):
        """Reads up to length bytes from regular file node starting at offset."""
        if offset >= node.size or length <= 0:
            return b""
        wanted = min(length, node.size - offset)
        return os.pread(self.blob_fd, wanted, node.offset + offset)

    def close(self):
        if self.blob_fd >= 0:
            os.close(self.blob_fd)
            self.blob_fd = -1

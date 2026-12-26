"""An inherited machine name. A launcher can provide this without an ns ID,
namespace handles, mutation, or a registry. Linux management is optional.
"""
import threading
from collections import namedtuple


class FixedNames(namedtuple("Names", "nodename domainname", defaults=("",))):
    __slots__ = ()
    managed = False

    def read(self):
        return self


class ManagedNames:
    """Mutable names shared by every holder of the same view."""

    managed = True

    def __init__(self, nodename="nano", domainname=""):
        self.lock = threading.Lock()
        self.nodename = nodename
        self.domainname = domainname

    def read(self):
        with self.lock:
            return FixedNames(self.nodename, self.domainname)

    def set_name(self, field, value):
        with self.lock:
            setattr(self, field, value)

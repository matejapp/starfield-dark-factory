"""Append-only journal with fsync, replayed at start."""

import json
import os


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _dump(entry):
    return (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")


class Journal:
    def __init__(self, data_dir):
        self.dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "journal.log")
        self.fh = None

    def read_all(self):
        """Return the list of complete entries; drop a torn tail."""
        entries = []
        if not os.path.exists(self.path):
            return entries
        good = 0
        with open(self.path, "rb") as f:
            data = f.read()
        pos = 0
        while pos < len(data):
            nl = data.find(b"\n", pos)
            if nl < 0:
                break
            line = data[pos:nl]
            try:
                entries.append(json.loads(line.decode("utf-8")))
            except ValueError:
                break
            pos = nl + 1
            good = pos
        if good != len(data):
            with open(self.path, "r+b") as f:
                f.truncate(good)
                f.flush()
                os.fsync(f.fileno())
        return entries

    def open_append(self):
        if self.fh is None:
            self.fh = open(self.path, "ab", buffering=0)

    def append(self, entry):
        self.open_append()
        self.fh.write(_dump(entry))
        os.fsync(self.fh.fileno())

    def rewrite(self, entries):
        """Atomically replace the journal with the given entries."""
        if self.fh is not None:
            self.fh.close()
            self.fh = None
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as f:
            for e in entries:
                f.write(e if isinstance(e, bytes) else _dump(e))  # bytes: an encoded line, newline included
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        _fsync_dir(self.dir)
        self.open_append()

    def close(self):
        if self.fh is not None:
            self.fh.close()
            self.fh = None

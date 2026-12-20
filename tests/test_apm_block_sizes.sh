#!/bin/sh
# Build small partition maps in memory so this test needs no disk image corpus.
command -v python3 >/dev/null || exit 77
exec python3 - <<'PY'
import os
import pathlib
import struct
import subprocess
import tempfile
import unittest


def make_image(path, block_size):
    image = bytearray(32 * block_size)
    struct.pack_into(">HHI", image, 0, 0x4552, block_size, 32)
    entries = [(1, 2, b"Partition map", b"Apple_partition_map"),
               (4, 20, b"Evidence", b"Apple_HFS")]
    for slot, (start, blocks, name, kind) in enumerate(entries, 1):
        struct.pack_into(">H2xIII32s32sIII", image, slot * block_size,
                         0x504d, len(entries), start, blocks, name, kind,
                         0, blocks, 0x33)
    path.write_bytes(image)


class PartitionMapTest(unittest.TestCase):
    def test_geometry(self):
        mmls = pathlib.Path("../tools/vstools/mmls")
        command = [str(mmls)]
        if not mmls.exists() and os.name != "nt":
            command = ["wine", str(mmls) + ".exe"]
        with tempfile.TemporaryDirectory(dir=".") as directory:
            path = pathlib.Path(directory) / "disk.raw"
            for block_size in (512, 2048, 4096):
                make_image(path, block_size)
                other_size = 2048 if block_size == 4096 else 4096
                for args in ([], ["-b", str(block_size)], ["-b", str(other_size)]):
                    with self.subTest(block_size=block_size, args=args):
                        result = subprocess.run(command + ["-i", "raw"] + args + [str(path)],
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                universal_newlines=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("Units are in %d-byte sectors" % block_size, result.stdout)
                        rows = [line.split() for line in result.stdout.splitlines()
                                if "Apple_" in line]
                        self.assertEqual([(row[-1], int(row[-4]), int(row[-2])) for row in rows],
                                         [("Apple_partition_map", 1, 2), ("Apple_HFS", 4, 20)])


unittest.main()
PY

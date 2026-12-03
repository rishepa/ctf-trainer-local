#!/usr/bin/env python3
"""
Solver for "Все легче чем кажется" (solar-09-forens2).

The UAC collection contains the attacker's replacement for /usr/sbin/sshd as
live_response/process/proc/<pid>/recovered_exe.  The binary is an ELF built
with Rust.  It asks for an access token and, when the token is correct, builds
and prints the flag at runtime.

The access token is not stored as a plain string.  Four small constructor
functions build it in four pieces, each from byte constants in .rodata with a
different transformation:

    17bef0 -> 6 bytes   (pseudo-random stream mixed with .rodata)
    17c010 -> 5 bytes   (xor two .rodata arrays, subtract index, rol 4)
    17c120 -> 5 bytes   (in-place chain, xor, subtract, ror)
    17c360 -> 5 bytes   (chained xor, then xor with index)

This script re-implements exactly those four constructors, obtains the token,
then runs the recovered binary with that token on stdin and extracts the flag
from its output.

The binary contains an anti-debug check that scans /proc and exits if it sees
process names such as gdb/ghidra/radare2/strace/...  To keep the solver
independent of whatever is running on the analyst's machine, the binary is
executed inside a private PID+mount namespace (unshare) when available, so the
/proc scan sees only the challenge process itself.  A plain direct run is used
as a fallback.
"""

import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

CHALLENGE_DIR = os.path.dirname(os.path.abspath(__file__))
ARCHIVE = os.path.join(
    CHALLENGE_DIR, "files", "uac-webtestinc-linux-20261014085246.tar.gz"
)

# Offsets inside the malicious ELF.  .rodata is mapped at file offset == vaddr.
OFF_C1 = 0x39B80          # 6 bytes
OFF_C2_A = 0x388B8        # 5 bytes
OFF_C2_B = 0x39B86        # 5 bytes
OFF_C3_A = 0x39B8B        # 5 bytes
OFF_C3_B = 0x389B8        # 5 bytes
OFF_C4 = 0x39B90          # 5 bytes


def rol8(value, count):
    count &= 7
    if count == 0:
        return value & 0xFF
    return ((value << count) | (value >> (8 - count))) & 0xFF


def ror8(value, count):
    count &= 7
    if count == 0:
        return value & 0xFF
    return ((value >> count) | (value << (8 - count))) & 0xFF


def derive_token(elf):
    """Rebuild the 21-byte access token the binary expects."""
    if len(elf) <= OFF_C4 + 5:
        raise RuntimeError("recovered_exe is too small / not the expected ELF")

    # --- piece 1: 17bef0 -------------------------------------------------
    # eax = 0x12345678
    # for i in 0..5:
    #     eax = eax * 0x19660d + 0x3c6ef35f
    #     out[5-i] = ((eax >> 24) & 0xff) ^ elf[0x39b80+i]
    eax = 0x12345678
    c1 = bytearray(6)
    for i in range(6):
        eax = (eax * 0x19660D + 0x3C6EF35F) & 0xFFFFFFFF
        c1[5 - i] = ((eax >> 24) & 0xFF) ^ elf[OFF_C1 + i]

    # --- piece 2: 17c010 -------------------------------------------------
    # out[i] = rol8( (A[i] ^ B[i]) - i, 4 )
    c2 = bytearray(5)
    for i in range(5):
        a = elf[OFF_C2_A + i]
        b = elf[OFF_C2_B + i]
        c2[i] = rol8(((a ^ b) - i) & 0xFF, 4)

    # --- piece 3: 17c120 -------------------------------------------------
    # Backwards chain over the first .rodata array:
    #   buf[4] = 0x77 ^ data[4]
    #   buf[i] = (buf[i+1] ^ data[i]) for i = 3..1
    #   buf[0] = buf[1] ^ 0xa8
    # Then out[i] = ror8(data2[i] ^ buf[i], i+1)
    data = elf[OFF_C3_A:OFF_C3_A + 5]
    buf = [0] * 5
    for i in (4, 3, 2, 1):
        previous = 0x77 if i == 4 else buf[i + 1]
        buf[i] = previous ^ data[i]
    buf[0] = buf[1] ^ 0xA8

    c3 = bytearray(5)
    for i in range(5):
        c3[i] = ror8((elf[OFF_C3_B + i] ^ buf[i]) & 0xFF, i + 1)

    # --- piece 4: 17c360 -------------------------------------------------
    # chained = 0x2b
    # for i in 0..4:
    #     chained ^= data[4-i]
    #     out[i] = chained ^ i
    chained = 0x2B
    c4 = bytearray(5)
    for i in range(5):
        chained ^= elf[OFF_C4 + (4 - i)]
        c4[i] = (chained ^ i) & 0xFF

    token = bytes(c1) + bytes(c2) + bytes(c3) + bytes(c4)
    if len(token) != 21:
        raise RuntimeError("unexpected token length: %d" % len(token))
    return token


def extract_recovered_exe(tmpdir):
    """Pull the malicious recovered_exe out of the UAC tarball."""
    if not os.path.isfile(ARCHIVE):
        raise RuntimeError("archive not found: %s" % ARCHIVE)

    candidates = []
    with tarfile.open(ARCHIVE, "r:gz") as tar:
        for member in tar:
            if not member.isfile():
                continue
            if not member.name.endswith("/recovered_exe"):
                continue
            src = tar.extractfile(member)
            if src is None:
                continue
            data = src.read()
            # The malicious binary is the Rust ELF that prompts "> ACCESS:".
            # There are several recovered_exe files in the collection; this
            # marker picks the right one without relying on the PID.
            if b"> ACCESS: " in data:
                candidates.append((len(data), member.name, data))

    if not candidates:
        raise RuntimeError("no recovered_exe containing '> ACCESS: ' in archive")

    # Pick the largest matching one (the Rust binary is ~3.9 MB).
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, name, data = candidates[0]
    path = os.path.join(tmpdir, "recovered_exe")
    with open(path, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o755)
    return path, data


def run_binary(binary, token):
    """Run recovered_exe with the token and return its combined output."""
    input_path = os.path.join(os.path.dirname(binary), "token.txt")
    with open(input_path, "wb") as fh:
        fh.write(token + b"\n")

    # The binary prints the flag and then enters a 60-second countdown.
    # A short timeout is enough; 'timeout' also makes sure the child is gone.
    sh = shutil.which("sh")
    timeout_bin = shutil.which("timeout")
    unshare = shutil.which("unshare")

    def direct_cmd(prefix):
        return prefix + [
            sh,
            "-c",
            'exec "$0" < "$1"',
            binary,
            input_path,
        ]

    attempts = []
    if unshare and timeout_bin:
        # Private PID+mount namespace: the anti-debug /proc scan sees only
        # this process tree, not gdb/ghidra/... running on the host.
        attempts.append(
            direct_cmd(
                [
                    timeout_bin,
                    "-s",
                    "KILL",
                    "3",
                    unshare,
                    "--user",
                    "--map-root-user",
                    "--pid",
                    "--fork",
                    "--mount-proc",
                ]
            )
        )
    if timeout_bin:
        attempts.append(direct_cmd([timeout_bin, "-s", "KILL", "3"]))

    last_output = b""
    for cmd in attempts:
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=20,
            )
            output = proc.stdout or b""
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or b""
        last_output = output
        if re.search(rb"SOLARCTF\{[^}\r\n]+\}", output):
            return output

    return last_output


def main():
    tmpdir = tempfile.mkdtemp(prefix="solar09-", dir="/tmp/opencode")
    try:
        binary, elf = extract_recovered_exe(tmpdir)
        token = derive_token(elf)
        output = run_binary(binary, token)
        match = re.search(rb"SOLARCTF\{[^}\r\n]+\}", output)
        if not match:
            # Useful diagnostic on stderr; stdout stays clean.
            sys.stderr.write(output.decode("utf-8", "replace"))
            raise RuntimeError("flag not found in binary output")

        print(match.group(0).decode("ascii"))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build the wheels of couldyou for PyPI.

Usage: packaging/build-wheels.py VERSION

VERSION is a PEP 440 version, for example 0.14.1. The script writes one wheel
for each platform in the root of the repository: couldyou-VERSION-py3-none-TAG.whl.

A wheel has the static binary of ADR 0028 as a script, so pip puts `couldyou` in
the bin directory of the environment. There is no Python code, and no sdist: a
platform with no wheel gets an install error. The script uses only the standard
library and the `go` command.
"""
import base64
import glob
import hashlib
import os
import subprocess
import sys
import tempfile
import zipfile

# Go target and the tags of the wheel. The Linux binary is static, so one wheel
# serves glibc and musl.
TARGETS = [
    ("linux", "amd64", "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64"),
    ("linux", "arm64", "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64"),
    ("darwin", "amd64", "macosx_11_0_x86_64"),
    ("darwin", "arm64", "macosx_11_0_arm64"),
]

DESCRIPTION = """\
# couldyou

`couldyou` is the client of [Pasteless](https://github.com/pasteless-dev/pasteless).
An agent in a sandbox runs `couldyou "COMMAND"`. A person approves the command, and it
runs on the host. It works like `ssh`.

This package has the program `couldyou` only. The runner and the approval UI are in the
`pasteless` package of Debian and Fedora. See the project page for the instructions.
"""


def go(*args, **env):
    r = subprocess.run(["go", *args], check=True, capture_output=True, text=True,
                       env={**os.environ, **env})
    return r.stdout


def read(path):
    with open(path) as f:
        return f.read()


def third_party_licenses():
    deps = go("list", "-deps", "-f",
              "{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}",
              "./cmd/couldyou")
    out = []
    for line in sorted(set(deps.split("\n")) - {""}):
        path, d = line.split(" ", 1)
        out.append("== %s\n\n%s\n" % (path, "".join(read(f) for f in sorted(glob.glob(d + "/LICENSE*")))))
    out.append("== the Go standard library\n\n" + read(os.path.join(go("env", "GOROOT").strip(), "LICENSE")))
    return "\n".join(out)


def metadata(version):
    return """\
Metadata-Version: 2.4
Name: couldyou
Version: %s
Summary: Ask a person to approve a command, then run it in a sandbox (the client of pasteless)
Project-URL: Homepage, https://github.com/pasteless-dev/pasteless
License-Expression: FSL-1.1-ALv2
License-File: LICENSE
License-File: THIRD-PARTY-LICENSES
Requires-Python: >=3.8
Description-Content-Type: text/markdown

%s""" % (version, DESCRIPTION)


def write_wheel(out, version, tag, binary, files):
    name = "couldyou-" + version
    dist = name + ".dist-info"
    tags = "".join("Tag: py3-none-%s\n" % t for t in tag.split("."))
    members = [
        (name + ".data/scripts/couldyou", binary, 0o755),
        (dist + "/METADATA", metadata(version).encode(), 0o644),
        (dist + "/WHEEL", ("Wheel-Version: 1.0\nGenerator: build-wheels.py\nRoot-Is-Purelib: false\n" + tags).encode(), 0o644),
    ]
    for n, data in files:
        members.append((dist + "/licenses/" + n, data, 0o644))
    record = "".join(
        "%s,sha256=%s,%d\n" % (n, base64.urlsafe_b64encode(hashlib.sha256(d).digest()).rstrip(b"=").decode(), len(d))
        for n, d, _ in members)
    members.append((dist + "/RECORD", (record + dist + "/RECORD,,\n").encode(), 0o644))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d, mode in members:
            info = zipfile.ZipInfo(n, (1980, 1, 1, 0, 0, 0))
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, d)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: build-wheels.py VERSION")
    version = sys.argv[1]
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    os.chdir(root)
    files = [("LICENSE", read("LICENSE").encode()),
             ("THIRD-PARTY-LICENSES", third_party_licenses().encode())]
    with tempfile.TemporaryDirectory() as tmp:
        for goos, goarch, tag in TARGETS:
            exe = os.path.join(tmp, "couldyou-%s-%s" % (goos, goarch))
            go("build", "-trimpath", "-ldflags=-s", "-o", exe, "./cmd/couldyou",
               CGO_ENABLED="0", GOOS=goos, GOARCH=goarch)
            with open(exe, "rb") as f:
                binary = f.read()
            write_wheel("couldyou-%s-py3-none-%s.whl" % (version, tag), version, tag, binary, files)


main()

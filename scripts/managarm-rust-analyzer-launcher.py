#!/usr/bin/env python3

# Runs rust-analyzer inside the build environment of a Rust package, so that it uses the
# same toolchain, sysroot and cargo-home as the build.
#
# Unlike clangd, rust-analyzer cannot map paths itself, so this script sits between the
# editor and the server and translates host paths to container paths and back.
#
# Configuration is taken from the command line or, since editors usually cannot pass
# arguments to rust-analyzer, from the environment:
#   build directory    first positional argument, or MANAGARM_BUILD_DIR
#   package            --package=<name>, or MANAGARM_RUST_PKG (default: managarm-system-rs)
#   xbstrap binary     --xbstrap-bin=<path>, or MANAGARM_XBSTRAP (default: xbstrap)
# Any other argument (e.g. --version) is passed to rust-analyzer, without path translation.

import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import urllib.parse

RUST_SRC_PATH = "@BUILD_ROOT@/tools/host-rust-analyzer/lib/rustlib/src/rust/library"
PROBE_MARKER = "managarm-rust-analyzer-launcher"


def fail(message):
    print(f"managarm-rust-analyzer-launcher: {message}", file=sys.stderr)
    sys.exit(1)


def xbstrap_lsp(config, program):
    return [
        *config["xbstrap"],
        "-C",
        config["build_dir"],
        "lsp",
        config["package"],
        "--extra-tools",
        "host-rust-analyzer",
        "--",
        *program,
    ]


def probe_roots(config):
    """Ask xbstrap for the (host, container) source and build roots."""
    names = ["HOST_SOURCE_ROOT", "HOST_BUILD_ROOT", "SOURCE_ROOT", "BUILD_ROOT"]
    probe = subprocess.run(
        xbstrap_lsp(config, ["printf", r"%s\n", PROBE_MARKER] + [f"@{x}@" for x in names]),
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    )
    lines = probe.stdout.decode("utf-8").splitlines()
    if probe.returncode or PROBE_MARKER not in lines:
        fail("could not determine the source and build roots from xbstrap")
    roots = dict(zip(names, lines[lines.index(PROBE_MARKER) + 1 :]))
    return [
        (roots["HOST_SOURCE_ROOT"], roots["SOURCE_ROOT"]),
        (roots["HOST_BUILD_ROOT"], roots["BUILD_ROOT"]),
    ]


def make_rewriter(mappings):
    """Return a function that replaces path prefixes in a raw JSON message."""
    table = {}
    for src, dst in mappings:
        if src == dst:
            continue
        table[src] = dst
        # Paths inside URIs may be percent-encoded.
        table[urllib.parse.quote(src)] = urllib.parse.quote(dst)
    if not table:
        return lambda body: body

    # Longest prefix first, and only match whole path components.
    alternatives = sorted(table, key=len, reverse=True)
    pattern = "(" + "|".join(re.escape(x) for x in alternatives) + r")(?![\w.+~-])"
    pattern = re.compile(pattern.encode("utf-8"))
    encoded = {k.encode("utf-8"): v.encode("utf-8") for k, v in table.items()}
    return lambda body: pattern.sub(lambda m: encoded[m.group(1)], body)


def read_message(stream):
    """Read one LSP message, returns its body or None on EOF."""
    length = None
    while True:
        line = stream.readline()
        if not line:
            return None
        line = line.rstrip(b"\r\n")
        if not line:
            break
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value.strip())
    if length is None:
        fail("received an LSP message without Content-Length")
    body = stream.read(length)
    if len(body) < length:
        return None
    return body


def forward(src, dst, rewrite):
    try:
        while (body := read_message(src)) is not None:
            body = rewrite(body)
            dst.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
            dst.flush()
    except (BrokenPipeError, ValueError):
        pass
    finally:
        try:
            dst.close()
        except BrokenPipeError:
            pass


def parse_args(argv):
    config = {
        "build_dir": os.environ.get("MANAGARM_BUILD_DIR"),
        "package": os.environ.get("MANAGARM_RUST_PKG", "managarm-system-rs"),
        "xbstrap": os.environ.get("MANAGARM_XBSTRAP", "xbstrap"),
    }
    passthrough = []
    build_dir = None
    for arg in argv:
        if arg.startswith("--package="):
            config["package"] = arg.split("=", 1)[1]
        elif arg.startswith("--xbstrap-bin="):
            config["xbstrap"] = arg.split("=", 1)[1]
        elif not arg.startswith("-") and build_dir is None:
            build_dir = arg
        else:
            passthrough.append(arg)
    config["build_dir"] = build_dir or config["build_dir"]
    config["xbstrap"] = shlex.split(config["xbstrap"])

    if not config["build_dir"]:
        fail("no build directory given (pass it as an argument or set MANAGARM_BUILD_DIR)")
    if not os.path.islink(os.path.join(config["build_dir"], "bootstrap.link")):
        fail(f"{config['build_dir']} is not an xbstrap build directory")
    return config, passthrough


def main():
    config, passthrough = parse_args(sys.argv[1:])
    server = ["env", f"RUST_SRC_PATH={RUST_SRC_PATH}", "rust-analyzer"]

    # Not running as a language server (e.g. --version), there is nothing to translate.
    if passthrough:
        sys.exit(subprocess.run(xbstrap_lsp(config, server + passthrough)).returncode)

    mappings = probe_roots(config)
    to_server = make_rewriter(mappings)
    to_client = make_rewriter([(dst, src) for src, dst in mappings])

    child = subprocess.Popen(
        xbstrap_lsp(config, server), stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )

    def terminate(signum, frame):
        child.terminate()

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)

    # When the editor closes our stdin, closing the server's stdin makes it exit as well.
    threading.Thread(
        target=forward, args=(sys.stdin.buffer, child.stdin, to_server), daemon=True
    ).start()
    forward(child.stdout, sys.stdout.buffer, to_client)
    # The other thread may still block on our stdin, which keeps a regular exit from finishing.
    os._exit(child.wait())


if __name__ == "__main__":
    main()

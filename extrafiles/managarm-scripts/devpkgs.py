#!/usr/bin/env python3

# Replaces packages with development builds from a build machine's xbstrap repository, and reverts them.
# The build machine serves its xbps-repo directory over HTTP, e.g., python3 -m http.server -d build/xbps-repo,
# and /etc/managarm/devpkgs.toml points to it: remote = "http://192.168.1.10:8000".

import argparse
import http.client
import os
import shutil
import subprocess
import sys
import tomllib
import urllib.request

from xbps_tools import XbpsError, xbps_cmd, xbps_install

# Relative to the root.
CONFIG_FILE = "etc/managarm/devpkgs.toml"
# The build machine's index, only used to find the files of the requested packages.
INDEX_DIR = "/var/lib/devpkgs/index"
# xbps only accepts unsigned repositories that are local, so the packages are downloaded into one.
# It only contains the requested packages: xbps also updates reverse dependencies and xbps itself
# from every repository that it sees, which would pull in builds that were never downloaded.
# The pkgdb records this path as the repository of the development builds, which is how they are found again.
# With --root, this is still a directory of the running system: xbps would record a path below the mount point.
REPO_DIR = "/var/lib/devpkgs/repo"
DOWNLOAD_TIMEOUT = 60


class DevpkgsError(Exception):
    pass


def log(message):
    print(f"devpkgs: {message}", flush=True)


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, **kwargs)


def load_remote(root):
    path = os.path.join(root, CONFIG_FILE)
    try:
        with open(path, "rb") as f:
            config = tomllib.load(f)
    except FileNotFoundError:
        raise DevpkgsError(f"{path} does not exist")
    except tomllib.TOMLDecodeError as e:
        raise DevpkgsError(f"{path}: {e}")
    if "remote" not in config:
        raise DevpkgsError(f"{path}: remote is missing")
    if not isinstance(config["remote"], str):
        raise DevpkgsError(f"{path}: remote must be a string")
    return config["remote"]


def recreate_dir(path):
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)


def download(url, path):
    log(f"downloading {url}")
    tmp = path + ".part"
    try:
        with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT) as response, open(tmp, "wb") as f:
            shutil.copyfileobj(response, f)
            # http.client returns short data instead of raising when the connection drops early.
            expected = response.headers.get("Content-Length")
            if expected is not None and f.tell() != int(expected):
                raise DevpkgsError(f"cannot download {url}: got {f.tell()} of {expected} bytes")
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise DevpkgsError(f"cannot download {url}: {e}")
    os.rename(tmp, path)


def xbps_arch():
    return run(["xbps-uhelper", "arch"], stdout=subprocess.PIPE, text=True).stdout.strip()


def repository_args(repositories):
    return [f"--repository={repository}" for repository in repositories]


# Other roots than the running system's are only unpacked, like in managarm-install.py.
def install(root, args, repositories=()):
    if os.path.realpath(root) == "/":
        run(xbps_cmd("xbps-install", root) + ["-y", *repository_args(repositories), *args])
    else:
        xbps_install(root, xbps_arch(), args, repositories)


def remote_property(pkg, prop):
    res = subprocess.run(
        ["xbps-query", "-i", f"--repository={INDEX_DIR}", "-p", prop, pkg],
        stdout=subprocess.PIPE, text=True,
    )
    if res.returncode or not res.stdout.strip():
        raise DevpkgsError(f"{pkg} is not in the repository of the build machine")
    return res.stdout.strip()


def upstream_has(root, pkg, repositories):
    cmd = xbps_cmd("xbps-query", root) + ["-R", *repository_args(repositories)]
    res = subprocess.run(cmd + ["-p", "pkgver", pkg], stdout=subprocess.DEVNULL)
    return res.returncode == 0


# Maps the names of the installed development builds to their pkgvers.
def dev_packages(root):
    # -s -p prints every case-insensitive substring match of the property, hence the exact comparison.
    res = run(xbps_cmd("xbps-query", root) + ["-s", REPO_DIR, "-p", "repository"], stdout=subprocess.PIPE, text=True)
    pkgs = {}
    for line in res.stdout.splitlines():
        pkgver, _, value = line.partition(": ")
        if value == REPO_DIR:
            pkgs[pkgver.rpartition("-")[0]] = pkgver
    return pkgs


# A repolocked package is only updated from the repository that it was installed from. REPO_DIR is not
# configured, so this keeps xbps from replacing development builds, whose versions are commit counts of a branch.
# Unlike hold, repolock also applies to reverse dependency updates and survives reinstallation.
def set_repolock(root, pkgs, lock):
    if pkgs:
        run(xbps_cmd("xbps-pkgdb", root) + ["-m", "repolock" if lock else "repounlock", *pkgs])


def cmd_use(args):
    remote = load_remote(args.root)

    arch = xbps_arch()
    recreate_dir(INDEX_DIR)
    recreate_dir(REPO_DIR)

    base = remote.rstrip("/") + "/"
    download(base + f"{arch}-repodata", os.path.join(INDEX_DIR, f"{arch}-repodata"))
    binpkgs = []
    for pkg in args.packages:
        # noarch packages carry that instead of the machine's architecture in their file name.
        fname = f"{remote_property(pkg, 'pkgver')}.{remote_property(pkg, 'architecture')}.xbps"
        download(base + fname, os.path.join(REPO_DIR, fname))
        binpkgs.append(os.path.join(REPO_DIR, fname))
    run(["xbps-rindex", "-a", *binpkgs])

    # -i keeps dependencies from being taken from the upstream repository, and -f reinstalls equal or older versions.
    try:
        install(args.root, ["-i", "-f", *args.packages], [REPO_DIR])
    finally:
        set_repolock(args.root, sorted(dev_packages(args.root)), True)

    for path in binpkgs:
        os.unlink(path)


def cmd_drop(args):
    dev = dev_packages(args.root)
    if args.all:
        pkgs = sorted(dev)
        if not pkgs:
            log("no development builds are installed")
            return
    else:
        unknown = [p for p in args.packages if p not in dev]
        if unknown:
            raise DevpkgsError(f"not development builds: {', '.join(unknown)}")
        pkgs = args.packages

    install(args.root, ["-S"], args.repository)
    missing = [p for p in pkgs if not upstream_has(args.root, p, args.repository)]
    if missing:
        raise DevpkgsError(f"not in the configured repositories, remove them with xbps-remove: {', '.join(missing)}")

    # REPO_DIR is not passed, so xbps does not see the development builds, and -f also takes older versions.
    set_repolock(args.root, pkgs, False)
    try:
        install(args.root, ["-f", *pkgs], args.repository)
    finally:
        dev = dev_packages(args.root)
        set_repolock(args.root, [p for p in pkgs if p in dev], True)


def cmd_list(args):
    for pkgver in sorted(dev_packages(args.root).values()):
        print(pkgver)


def main():
    parser = argparse.ArgumentParser(description="Use development builds of packages from a build machine")
    subparsers = parser.add_subparsers(dest="command", required=True)

    root_parser = argparse.ArgumentParser(add_help=False)
    root_parser.add_argument(
        "--root", default="/", metavar="DIR",
        help="Root of the installation; other roots than / are configured on their next boot (default: /)",
    )

    use_parser = subparsers.add_parser(
        "use", parents=[root_parser],
        help="Install the newest development builds of packages, or update them",
    )
    use_parser.add_argument("packages", nargs="+", metavar="PACKAGE")
    use_parser.set_defaults(func=cmd_use)

    drop_parser = subparsers.add_parser(
        "drop", parents=[root_parser],
        help="Replace development builds by the packages of the configured repositories",
    )
    drop_parser.add_argument(
        "-R", "--repository", action="append", default=[], metavar="URL",
        help="Additional xbps repository for this drop only; can be given multiple times",
    )
    drop_parser.add_argument("--all", action="store_true", help="Drop all development builds")
    drop_parser.add_argument("packages", nargs="*", metavar="PACKAGE")
    drop_parser.set_defaults(func=cmd_drop)

    list_parser = subparsers.add_parser("list", parents=[root_parser], help="List the installed development builds")
    list_parser.set_defaults(func=cmd_list)

    args = parser.parse_args()

    if args.command == "drop" and args.all == bool(args.packages):
        drop_parser.error("pass either packages or --all")

    try:
        if args.command != "list" and os.geteuid() != 0:
            raise DevpkgsError("must be run as root")
        args.func(args)
    except (DevpkgsError, XbpsError) as e:
        print(f"devpkgs: error: {e}", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"devpkgs: error: {' '.join(e.cmd)} failed with status {e.returncode}", file=sys.stderr)
        sys.exit(1)
    except OSError as e:
        print(f"devpkgs: error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

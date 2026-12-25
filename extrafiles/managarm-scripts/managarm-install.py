#!/usr/bin/env python3

# Installs Managarm from an xbps repository that provision-sysroot.py sets up.
# The host (CI's image builds) and the target run this script, so it only uses the stdlib.

import argparse
import ctypes
import getpass
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
import tomllib

from xbps_tools import XbpsError, xbps_cmd, xbps_install, xbps_tool

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
PROVISION = os.path.join(SCRIPT_DIR, "provision-sysroot.py")
DEVPKGS = os.path.join(SCRIPT_DIR, "devpkgs.py")
LIVE_HOSTNAME = "managarm"

# The live image's accounts: the managarm user and root with their known passwords, SSH password logins.
LIVE_ACCOUNTS = [
    "--user", "managarm",
    "--groups", "managarm", "wheel,users",
    "--password-hash", "managarm", "WJg36EZUlJ96k",
    "--password-hash", "root", "4T1CNB2BgzJeI",
    "--sshd-password-auth",
]

BIOS_BOOT_TYPE = "21686148-6449-6E6F-744E-656564454649"
ESP_TYPE = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
ROOT_TYPE = "64212B3B-56A1-4DFB-971E-BC8CD027996A"
# The root takes the rest of the disk.
PART_SIZES = {BIOS_BOOT_TYPE: "16MiB", ESP_TYPE: "256MiB", ROOT_TYPE: "+"}
# What every installation gets, regardless of --package; base brings the kernel, the system, kmscon and these scripts.
# TODO: Remove limine, mtools and python once base includes them also in the stable repository.
BOOT_PACKAGES = ["base", "limine", "mtools", "python"]
DISK_TOOLS = {
    "mount": "util-linux",
    "sfdisk": "util-linux",
    "mke2fs": "e2fsprogs",
    "e2fsck": "e2fsprogs",
    "mkfs.vfat": "dosfstools",
    "fsck.fat": "dosfstools",
    "mcopy": "mtools",
    "xbps-install": "xbps",
}
# Older versions configure unpacked packages instead of updating or reinstalling them, even with -U, which skips
# their scripts under XBPS_TARGET_ARCH; this matters when repair finds packages that no boot has configured yet.
REPAIR_MIN_XBPS = "xbps-0.59.2.1_12"


class InstallError(Exception):
    pass


def log(message):
    print(f"managarm-install: {message}", flush=True)


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, **kwargs)


def provision(root, *args):
    run([sys.executable, PROVISION, "apply", "--root", root, *args])


def check_provision(*args):
    run([sys.executable, PROVISION, "check", *args])


# The options for the final provisioning pass that come from the user.
def config_args(hostname, account_args):
    return ["--hostname", hostname, *account_args]


def populate_root(root, arch, channel, packages, hostname, account_args, repositories=()):
    # xbps-install takes the repository and its signing key from the root, so this goes first.
    provision(root, "--arch", arch, f"--xbps-{channel}")

    xbps_install(root, arch, ["-S", *packages], repositories)

    # After the packages, which may have created /root with mode 0755.
    # The packages' sysusers and preset hooks only run on the first boot, but the accounts need groups such as wheel,
    # and the first boot's job would not pull in the units that the presets enable.
    provision(root, "--base-dirs", "--sysusers", "--systemd-presets", *config_args(hostname, account_args))


def cmd_sysroot(args):
    # TODO: Remove limine once base includes it also in the stable repository.
    populate_root(args.root, args.arch, args.xbps_channel, ["base", "limine"], LIVE_HOSTNAME, LIVE_ACCOUNTS)


def disk_account_args(user, password_hash):
    account_args = ["--user", user, "--groups", user, "wheel,users"]
    if password_hash is not None:
        account_args += ["--password-hash", user, password_hash]
    return account_args


# Partition nodes are numbered from zero, e.g. sda0 or nvme0n1p0.
def part_name(disk, idx):
    return f"{disk}p{idx}" if disk[-1].isdigit() else f"{disk}{idx}"


# Returns the disk that a partition belongs to, or None if the device is not a partition.
def disk_of_part(dev):
    for disk in os.listdir("/sys/block"):
        if dev == disk or not dev.startswith(disk):
            continue
        m = re.fullmatch(r"p?([0-9]+)", dev[len(disk):])
        if m and part_name(disk, int(m.group(1))) == dev:
            return disk
    return None


# Returns (type, uuid) of each of a disk's partitions, in the order in which they are numbered.
def partitions_of(disk):
    dump = run(["sfdisk", "-J", f"/dev/{disk}"], capture_output=True, text=True).stdout
    return [
        (part["type"].upper(), part.get("uuid", "").lower())
        for part in json.loads(dump)["partitiontable"]["partitions"]
    ]


def disk_bytes(disk):
    with open(f"/sys/block/{disk}/size") as f:
        return int(f.read()) * 512


def wait_for_node(name):
    for _ in range(100):
        if os.path.exists(f"/dev/{name}"):
            return True
        time.sleep(0.1)
    return False


def hash_password(password):
    # Python 3.13 removed the crypt module, so call libxcrypt (part of base) directly.
    for soname in ["libcrypt.so.2", "libcrypt.so.1"]:
        try:
            libcrypt = ctypes.CDLL(soname)
            break
        except OSError:
            continue
    else:
        raise InstallError("libcrypt not found, install libxcrypt or pass --password-hash")
    libcrypt.crypt_gensalt.restype = ctypes.c_char_p
    libcrypt.crypt_gensalt.argtypes = [ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_int]
    libcrypt.crypt.restype = ctypes.c_char_p
    libcrypt.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]

    # Pass the random bytes ourselves instead of relying on libxcrypt's own entropy source.
    rbytes = os.urandom(32)
    setting = libcrypt.crypt_gensalt(b"$y$", 0, rbytes, len(rbytes))
    if not setting:
        raise InstallError("crypt_gensalt() failed")
    hashed = libcrypt.crypt(password.encode(), setting)
    # libxcrypt reports failures with a hash that starts with "*".
    if not hashed or hashed.startswith(b"*"):
        raise InstallError("crypt() failed")
    return hashed.decode()


def ask_password(user):
    while True:
        password = getpass.getpass(f"Password for {user}: ")
        if not password:
            print("The password must not be empty.")
            continue
        if getpass.getpass(f"Password for {user} (again): ") == password:
            return password
        print("The passwords do not match.")


# update-boot.py reads this, both now and when it regenerates the boot files on the installed system.
def write_partition_config(root, root_partuuid, esp_partuuid):
    path = os.path.join(root, "etc/managarm/partitions.toml")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(f'[root]\npartuuid = "{root_partuuid}"\n\n[esp]\npartuuid = "{esp_partuuid}"\n')


def boot_part_types(arch):
    # Only x86_64 boots via BIOS, where Limine's stages need a partition of their own.
    return [BIOS_BOOT_TYPE, ESP_TYPE, ROOT_TYPE] if arch == "x86_64" else [ESP_TYPE, ROOT_TYPE]


def check_disk(target):
    if os.geteuid() != 0:
        raise InstallError("must be run as root")

    missing = sorted({package for tool, package in DISK_TOOLS.items() if not shutil.which(tool)})
    if missing:
        raise InstallError(f"missing tools, install these packages first: {' '.join(missing)}")

    if not os.path.exists(f"/dev/{target}"):
        raise InstallError(f"/dev/{target} does not exist")
    if not os.path.isdir(f"/sys/block/{target}"):
        raise InstallError(f"/dev/{target} is not a disk")
    if disk_of_part(target):
        raise InstallError(f"/dev/{target} is a partition, pass the whole disk")


def check_layout(target, part_types):
    parts = partitions_of(target)
    types = [part_type for part_type, _ in parts]
    if types != part_types:
        raise InstallError(f"unexpected partition layout on /dev/{target}: {' '.join(types)}")
    return parts


def cmd_disk(args):
    target = args.disk.removeprefix("/dev/")
    root = args.mountpoint
    packages = args.packages + BOOT_PACKAGES
    # TODO: The aarch64 and riscv64 code paths are untested, including those of update-boot.py update-esp.
    arch = platform.machine()
    part_types = boot_part_types(arch)

    # populate_root() would only find invalid options after the disk is wiped. A hash entered below is always valid.
    check_provision(*config_args(args.hostname, disk_account_args(args.user, args.password_hash)))

    check_disk(target)

    password_hash = args.password_hash
    if password_hash is None and not args.yes:
        password_hash = hash_password(ask_password(args.user))

    log(f"target: /dev/{target} ({disk_bytes(target) // (1 << 30)} GiB)")
    log(f"repository: {', '.join([args.xbps_channel, *args.repository])}")
    log(f"packages: {' '.join(packages)}")
    log(f"hostname: {args.hostname}")
    if password_hash is None:
        log(f"warning: {args.user} gets no password and cannot log in until one is set")

    if not args.yes:
        if args.keep_partitions:
            print(f"The ESP and root partitions of /dev/{target} will be reformatted.")
        else:
            print(f"ALL DATA ON /dev/{target} WILL BE DESTROYED.")
        if input("Type 'yes' to continue: ") != "yes":
            raise InstallError("aborted")

    target_parts = [part_name(target, idx) for idx in range(len(part_types))]
    target_esp, target_root = target_parts[-2:]

    if not args.keep_partitions:
        if os.path.exists(f"/dev/{target_parts[0]}"):
            raise InstallError(
                f"/dev/{target} already has partitions; Managarm can only re-read the partition table"
                " of a disk without partitions. Either rerun with --keep-partitions or wipe the disk"
                f" (wipefs -a /dev/{target}), reboot and rerun."
            )
        log(f"partitioning /dev/{target}")
        run(
            ["sfdisk", "--wipe", "always", "--wipe-partitions", "always", f"/dev/{target}"],
            input="label: gpt\n" + "".join(f"size={PART_SIZES[t]}, type={t}\n" for t in part_types),
            text=True,
        )

    for node in target_parts:
        if not wait_for_node(node):
            raise InstallError(f"/dev/{node} did not appear, reboot and rerun with --keep-partitions")
    parts = check_layout(target, part_types)
    esp_partuuid = parts[-2][1]
    root_partuuid = parts[-1][1]

    log("creating file systems")
    run(["mkfs.vfat", "-F", "32", "-n", "ESP", f"/dev/{target_esp}"], stdout=subprocess.DEVNULL)
    run(["mke2fs", "-F", "-q", "-t", "ext2", "-E", "nodiscard", "-L", "managarm_rootfs", f"/dev/{target_root}"])

    log(f"mounting /dev/{target_root} on {root}")
    os.makedirs(root, exist_ok=True)
    run(["mount", "-t", "ext2", f"/dev/{target_root}", root])

    log("installing packages, this takes a while")
    account_args = disk_account_args(args.user, password_hash)
    populate_root(root, arch, args.xbps_channel, packages, args.hostname, account_args, args.repository)

    write_partition_config(root, root_partuuid, esp_partuuid)

    log("installing the boot files")
    # The installed update-boot.py picks the boot entries that match the installed packages.
    run([sys.executable, os.path.join(root, "usr/managarm/bin/update-boot.py"), "update-esp", "--root", root])

    # There is no umount(2) on Managarm yet; update-boot.py's final sync wrote everything back.
    log("done; remove the installation medium and reboot")


# Returns the device numbers of the block devices that are mounted.
def mounted_devices():
    rdevs = set()
    with open("/proc/mounts") as f:
        for line in f:
            source = line.split(" ", 1)[0]
            try:
                st = os.stat(source)
            except OSError:
                continue
            if stat.S_ISBLK(st.st_mode):
                rdevs.add(st.st_rdev)
    return rdevs


def check_root_fs(dev):
    # Managarm's ext2 driver never marks the file system as dirty, so -f checks it even if it looks clean.
    status = subprocess.run(["e2fsck", "-f", "-p", f"/dev/{dev}"]).returncode
    # Preen mode only makes the fixes that are safe without asking.
    if status & 4:
        log("e2fsck -p cannot fix all errors, rerunning it with -y")
        status = subprocess.run(["e2fsck", "-f", "-y", f"/dev/{dev}"]).returncode
    # The low bits only report errors that were fixed.
    if status & ~3:
        raise InstallError(f"e2fsck failed with status {status} on /dev/{dev}")


def check_esp_fs(dev):
    status = subprocess.run(["fsck.fat", "-a", f"/dev/{dev}"]).returncode
    if status > 1:
        raise InstallError(f"fsck.fat failed with status {status} on /dev/{dev}")
    # fsck.fat exits with 1 whenever it found errors, so only a second, read-only pass tells whether it fixed them.
    if status and subprocess.run(["fsck.fat", "-n", f"/dev/{dev}"]).returncode:
        raise InstallError(f"fsck.fat cannot fix the errors on /dev/{dev}")


def check_partition_config(root, root_partuuid, esp_partuuid):
    path = os.path.join(root, "etc/managarm/partitions.toml")
    try:
        with open(path, "rb") as f:
            config = tomllib.load(f)
    except FileNotFoundError:
        raise InstallError(f"{path} does not exist, the root was not installed by managarm-install.py disk")
    except tomllib.TOMLDecodeError as e:
        raise InstallError(f"{path}: {e}")
    for section, partuuid in [("root", root_partuuid), ("esp", esp_partuuid)]:
        table = config.get(section)
        value = table.get("partuuid") if isinstance(table, dict) else None
        if not isinstance(value, str) or value.lower() != partuuid:
            raise InstallError(f"{path}: {section}.partuuid does not match the partition table")


# Returns the names of the installed packages.
def installed_packages(root):
    listing = run(xbps_cmd("xbps-query", root) + ["-l"], capture_output=True, text=True).stdout
    # Each line is the state (e.g., ii or uu), the pkgver and the description.
    return {fields[1].rpartition("-")[0] for fields in map(str.split, listing.splitlines()) if len(fields) >= 2}


# Returns the packages that xbps-pkgdb reports as damaged, e.g., with files that are missing or whose hashes differ.
def damaged_packages(root, installed):
    res = subprocess.run(xbps_cmd("xbps-pkgdb", root) + ["-a"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True)
    damaged = set()
    for line in res.stdout.splitlines():
        print(line, flush=True)
        # Most reports go through xbps_error_printf(), but some lack its prefix.
        m = re.match(r"(?:ERROR: )?([^\s:]+): ", line)
        if m and m.group(1) in installed:
            damaged.add(m.group(1))
    if res.returncode and not damaged:
        raise InstallError(f"xbps-pkgdb -a failed with status {res.returncode}")
    return sorted(damaged)


# Returns the names of the installed development builds.
def dev_packages(root):
    listing = run([sys.executable, DEVPKGS, "list", "--root", root], stdout=subprocess.PIPE, text=True).stdout
    return {pkgver.rpartition("-")[0] for pkgver in listing.splitlines()}


# Returns false if development builds could not be replaced.
def repair_dev_packages(root, damaged, action, repositories):
    if action is None:
        log(f"warning: leaving damaged development builds as they are: {' '.join(damaged)}; "
            "see --drop-damaged-devpkgs and --reinstall-damaged-devpkgs")
        return True
    cmd = [sys.executable, DEVPKGS, action, "--root", root]
    if action == "drop":
        for repository in repositories:
            cmd += ["-R", repository]
    log(f"replacing damaged development builds: {' '.join(damaged)}")
    return subprocess.run(cmd + damaged).returncode == 0


def cmd_repair(args):
    target = args.disk.removeprefix("/dev/")
    root = args.mountpoint
    arch = platform.machine()

    check_disk(target)
    xbps_pkgver = run([xbps_tool("xbps-query"), "-p", "pkgver", "xbps"], capture_output=True, text=True).stdout.strip()
    if subprocess.run([xbps_tool("xbps-uhelper"), "cmpver", xbps_pkgver, REPAIR_MIN_XBPS]).returncode == 255:
        raise InstallError(f"{xbps_pkgver} is too old, repair needs {REPAIR_MIN_XBPS} or newer")
    parts = check_layout(target, boot_part_types(arch))
    target_esp, target_root = [part_name(target, idx) for idx in range(len(parts))][-2:]
    esp_partuuid = parts[-2][1]
    root_partuuid = parts[-1][1]

    # Without umount(2), a root that this command repaired stays mounted until the next boot.
    mounted = mounted_devices()
    for node in [target_esp, target_root]:
        if not wait_for_node(node):
            raise InstallError(f"/dev/{node} does not exist")
        if os.stat(f"/dev/{node}").st_rdev in mounted:
            raise InstallError(f"/dev/{node} is mounted; boot another system, e.g., the live image, and rerun")
    if os.path.ismount(root):
        raise InstallError(f"{root} is a mount point already, pass another one with --mountpoint")

    log(f"target: /dev/{target} ({disk_bytes(target) // (1 << 30)} GiB)")
    if args.repository:
        log(f"additional repositories: {', '.join(args.repository)}")

    if not args.yes:
        print(f"The file systems on /dev/{target} will be repaired and its packages will be updated.")
        if input("Type 'yes' to continue: ") != "yes":
            raise InstallError("aborted")

    log("checking the file systems")
    check_root_fs(target_root)
    check_esp_fs(target_esp)

    log(f"mounting /dev/{target_root} on {root}")
    os.makedirs(root, exist_ok=True)
    run(["mount", "-t", "ext2", f"/dev/{target_root}", root])
    check_partition_config(root, root_partuuid, esp_partuuid)

    lost_found = os.path.join(root, "lost+found")
    if os.path.isdir(lost_found) and os.listdir(lost_found):
        log(f"warning: {lost_found} is not empty, e2fsck may have moved damaged files there; consider --verify")
    # Without its package database, xbps would consider nothing installed and have nothing to update.
    if "base" not in installed_packages(root):
        raise InstallError(
            f"xbps does not list base as installed in {root}, its package database may be in {lost_found}"
        )

    log("updating packages, this takes a while")
    # The root keeps its repository, but its keys may be older than ours.
    provision(root, "--xbps-keys")
    xbps_install(root, arch, ["-S"], args.repository)
    # Development builds of devpkgs.py are repolocked to a repository that is not configured. -u skips them, but
    # updating or reinstalling them by name fails.
    if "xbps" in dev_packages(root):
        log("warning: xbps is a development build and is not updated")
    else:
        # xbps refuses to update anything else while xbps itself is out of date.
        xbps_install(root, arch, ["-u", "xbps"], args.repository)
    xbps_install(root, arch, ["-u"], args.repository)

    # xbps only writes its package database once a transaction is complete, so the files of an interrupted
    # transaction can only be found by their hashes.
    dev_repaired = True
    if args.verify:
        log("verifying the installed files, this takes a while")
        damaged = damaged_packages(root, installed_packages(root))
        dev = dev_packages(root)
        damaged_dev = [pkg for pkg in damaged if pkg in dev]
        damaged = [pkg for pkg in damaged if pkg not in dev]
        if damaged:
            log(f"reinstalling damaged packages: {' '.join(damaged)}")
            xbps_install(root, arch, ["-f", *damaged], args.repository)
        if damaged_dev:
            dev_repaired = repair_dev_packages(root, damaged_dev, args.damaged_devpkgs, args.repository)

    # e2fsck may have removed directories that packages cannot ship, such as mount points.
    provision(root, "--base-dirs")

    log("installing the boot files")
    # The package scripts that update the ESP only run on the next boot, which already needs the updated files.
    # --force also rewrites files whose content differs from what the ESP's stamp records.
    update_boot = os.path.join(root, "usr/managarm/bin/update-boot.py")
    run([sys.executable, update_boot, "update-esp", "--root", root, "--force"])

    # Only fail now, so that the ESP matches the packages that were updated above.
    if not dev_repaired:
        raise InstallError(f"could not replace the damaged development builds: {' '.join(damaged_dev)}")

    # update-boot.py's final sync wrote everything back.
    log("done; remove the installation medium and reboot")


def main():
    parser = argparse.ArgumentParser(description="Install Managarm")
    subparsers = parser.add_subparsers(dest="command", required=True)

    xbps_parser = argparse.ArgumentParser(add_help=False)
    xbps_group = xbps_parser.add_mutually_exclusive_group()
    xbps_group.add_argument(
        "--xbps-stable", dest="xbps_channel", action="store_const", const="stable",
        default="stable", help="Install from the stable xbps repository (default)",
    )
    xbps_group.add_argument(
        "--xbps-nightly", dest="xbps_channel", action="store_const", const="nightly",
        help="Install from the nightly xbps repository",
    )

    sysroot_parser = subparsers.add_parser(
        "sysroot", parents=[xbps_parser],
        help="Install base and limine into a directory on the build host, as for the live image",
    )
    sysroot_parser.add_argument(
        "--arch", default="x86_64", help="Target architecture (default: x86_64)"
    )
    sysroot_parser.add_argument("root", metavar="ROOT", help="Directory to install into")
    sysroot_parser.set_defaults(func=cmd_sysroot)

    disk_parser = subparsers.add_parser(
        "disk", parents=[xbps_parser],
        help="Install onto a disk from within a running Managarm system; ALL DATA ON IT IS DESTROYED",
    )
    disk_parser.add_argument(
        "-R", "--repository", action="append", default=[], metavar="URL",
        help="Additional xbps repository for this installation only; can be given multiple times",
    )
    disk_parser.add_argument(
        "-p", "--package", dest="packages", action="append", default=[], metavar="PKG",
        help="Package to install in addition to the ones needed to boot; can be given multiple times",
    )
    disk_parser.add_argument(
        "-m", "--mountpoint", default="/mnt/managarm-install", metavar="DIR",
        help="Where to mount the new root (default: /mnt/managarm-install)",
    )
    disk_parser.add_argument(
        "-k", "--keep-partitions", action="store_true",
        help="Reuse the partitions of a previous run instead of repartitioning",
    )
    disk_parser.add_argument("-y", "--yes", action="store_true", help="Do not ask for confirmation or a password")
    disk_parser.add_argument(
        "--hostname", default=LIVE_HOSTNAME, metavar="NAME",
        help=f"Hostname of the installation (default: {LIVE_HOSTNAME})",
    )
    disk_parser.add_argument("--user", default="managarm", help="Login user to create (default: managarm)")
    disk_parser.add_argument(
        "--password-hash", metavar="HASH",
        help="crypt(3) hash of the user's password; asked for interactively unless --yes is given",
    )
    disk_parser.add_argument("disk", metavar="DISK", help="Disk to install onto, e.g. /dev/nvme0n1")
    disk_parser.set_defaults(func=cmd_disk)

    repair_parser = subparsers.add_parser(
        "repair",
        help="Repair the file systems of an installation from another system, update its packages and its boot files",
    )
    repair_parser.add_argument(
        "-R", "--repository", action="append", default=[], metavar="URL",
        help="Additional xbps repository for this repair only; can be given multiple times",
    )
    repair_parser.add_argument(
        "-m", "--mountpoint", default="/mnt/managarm-install", metavar="DIR",
        help="Where to mount the installation's root (default: /mnt/managarm-install)",
    )
    repair_parser.add_argument(
        "--verify", action="store_true",
        help="Check the hashes of all installed files and reinstall the packages of damaged ones",
    )
    devpkgs_group = repair_parser.add_mutually_exclusive_group()
    devpkgs_group.add_argument(
        "--drop-damaged-devpkgs", dest="damaged_devpkgs", action="store_const", const="drop",
        help="With --verify, replace damaged development builds of devpkgs.py by the packages of the repositories",
    )
    devpkgs_group.add_argument(
        "--reinstall-damaged-devpkgs", dest="damaged_devpkgs", action="store_const", const="use",
        help="With --verify, replace damaged development builds of devpkgs.py by the build machine's newest ones",
    )
    repair_parser.add_argument("-y", "--yes", action="store_true", help="Do not ask for confirmation")
    repair_parser.add_argument("disk", metavar="DISK", help="Disk of the installation, e.g. /dev/nvme0n1")
    repair_parser.set_defaults(func=cmd_repair)

    args = parser.parse_args()

    if args.command == "repair" and args.damaged_devpkgs and not args.verify:
        repair_parser.error("--drop-damaged-devpkgs and --reinstall-damaged-devpkgs need --verify")

    try:
        args.func(args)
    except (InstallError, XbpsError) as e:
        print(f"managarm-install: error: {e}", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"managarm-install: error: {' '.join(e.cmd)} failed with status {e.returncode}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

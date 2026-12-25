# Runs xbps on a root directory, shared by the scripts next to this file.
# The host and the target import this module, so it only uses the stdlib.

import os
import shutil
import subprocess


class XbpsError(Exception):
    pass


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, **kwargs)


def xbps_tool(name):
    # On the build host, xbstrap's static xbps is the one that can install Managarm packages.
    host_tool = os.path.expanduser(f"~/.xbstrap/bin/{name}")
    if os.path.exists(host_tool):
        return host_tool
    tool = shutil.which(name)
    if not tool:
        raise XbpsError(f"{name} not found")
    return tool


def xbps_cmd(name, root):
    # The host's xbps may have been built with another sysconfdir, so name the root's config explicitly.
    conf_dir = os.path.abspath(os.path.join(root, "etc/xbps.d"))
    return [xbps_tool(name), "-r", root, "-C", conf_dir]


def xbps_install(root, arch, args, repositories=()):
    cmd = xbps_cmd("xbps-install", root) + ["-y", "-U"]
    for repository in repositories:
        cmd += ["-R", repository]
    # XBPS_TARGET_ARCH skips the package scripts even if it matches the native architecture, and -U
    # keeps the packages unconfigured, so that xbps-reconfigure configures them on the next boot.
    run(cmd + args, env={**os.environ, "XBPS_TARGET_ARCH": arch})

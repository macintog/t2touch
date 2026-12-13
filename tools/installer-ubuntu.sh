#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Sourced by the Ubuntu branch of install.sh and uninstall.sh.

ubuntu_pam_directory() {
  local package files path
  package="libpam-modules:$(dpkg --print-architecture)" || return 1
  files=$(dpkg-query -L "$package") || return 1
  path=$(sed -nE 's#^((/usr)?/lib/[A-Za-z0-9_-]+/security)/pam_unix\.so$#\1#p' <<<"$files")
  if [[ -z $path || $path == *$'\n'* || ! -f $path/pam_unix.so ]]; then
    echo "Cannot locate the native Ubuntu PAM module directory." >&2
    return 1
  fi
  printf '%s\n' "$path"
}

ubuntu_require_process_fd() {
  local credentials
  if credentials=$(busctl --system call org.freedesktop.DBus /org/freedesktop/DBus \
      org.freedesktop.DBus GetConnectionCredentials s org.freedesktop.systemd1) &&
      [[ $credentials == *'"ProcessFD" h '* ]]; then
    return 0
  fi
  echo "The system D-Bus must supply ProcessFD for T2Touch caller authorization." >&2
  echo "See docs/UBUNTU.md for the Ubuntu bring-up requirements." >&2
  return 1
}

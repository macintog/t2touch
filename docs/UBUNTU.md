# Ubuntu bring-up

The Ubuntu installer path is under validation on Ubuntu 24.04 LTS (Noble),
x86-64, with a T2 Linux kernel. Fresh installation and removal
remain unqualified. The usual [macOS safety guard](../README.md)
and all existing transport and native-identity gates apply.

## Tested hardware

The [MacBookAir8,2 hardware report](https://github.com/macintog/t2touch/pull/44)
records successful enrollment, standalone verification, GNOME screen unlock
and graphical `pkexec` authorization on a 2019 Intel MacBook Air running
Ubuntu 24.04.5 LTS and bridgeOS `24P6005`. The test used a combined local
port, a separately patched T2 kernel and local desktop configuration.
Fresh installation and removal with this adapter still need testing.

## Prerequisites

Use the distribution packages for `python3`, `python3-venv`,
`build-essential`, `libpam0g-dev`, `libssl-dev`, `dkms`, `initramfs-tools`,
`iproute2`, `iputils-ping`, and `fprintd`, plus headers matching the intended
T2 kernel. Kernels that bind `APP0001` with `macsmc_acpi` need a separate
publisher-enabled kernel package and a successful boot-policy response
before installation. The existing `applesmc` path uses DKMS. Retain the
stock `fprintd` package for the D-Bus service registration,
client tools, and restoration on removal. The optional `libpam-fprintd`
package supplies Ubuntu's PAM profile for a later, separately tested rollout.

The installer uses `python3 -m venv` and the existing hash locks, including the
vendored pymobiledevice3 wheel. The custom PAM shared object is installed next to
the native Ubuntu `pam_unix.so`, using the native `libpam-modules` package file
list. The installer leaves all PAM service files and profile selection alone.

The live system bus must supply a pinned `ProcessFD` for client authorization.
This read-only check on a long-lived connection previews the installer gate.

```sh
busctl --system call org.freedesktop.DBus /org/freedesktop/DBus \
  org.freedesktop.DBus GetConnectionCredentials s org.freedesktop.systemd1
```

Look for `"ProcessFD" h` in the reply. The stock Noble `dbus-daemon` tested
here lacks it. Ubuntu's packaged `dbus-broker` supplied a usable pidfd in a
private test, but switching the system bus is a separate host change. Validate
the broker's system service and AppArmor D-Bus mediation with the intended
kernel in a disposable environment before any live switch. The installer
does not change the bus provider. T2Touch still validates the descriptor
against the exact caller PID at runtime. See the [D-Bus credential contract](https://dbus.freedesktop.org/doc/dbus-specification.html#bus-messages-get-connection-credentials)
and the [dbus-broker release notes](https://github.com/bus1/dbus-broker/blob/main/NEWS.md).

## Installation and verification

Once the boot, bus, and firmware prerequisites have been verified and native
first-run actions are authorized, run `sudo ./install.sh` as the target desktop
user. A new Linux-native first run can create an identity. For unfamiliar
firmware, establish the boot-state and identity-create protocol evidence before
using this path. An exit status of 3 can mean the installer staged a reboot
prerequisite. Check its output and the boot entry before restarting.

The installer stages the PCI modalias blacklist before the applesmc prerequisite
can request a reboot. It updates the running kernel's existing initramfs through
`update-initramfs`. The service chain checks the configured Apple CDC-NCM
interface against its USB identity, sets up private IPv6 link-local connectivity
on that interface alone, and refreshes the advertised BiometricKit port before
the SEP service runs. The network service does not change default routes or
global NetworkManager policy.

T2Touch supplies the full `/etc/systemd/system/fprintd.service` unit with its
own dependencies, IPv6 access, and constrained SEP device access. Ubuntu's
vendor service is still on disk, and its D-Bus activation file already targets
`fprintd.service`. Existing administrator drop-ins would apply to the
replacement unit too. Review the effective unit and D-Bus policy before test
activation. The T2Touch policy grants direct access to root and the configured
desktop user. GDM and GNOME paths may involve another service account and have
their own validation requirement.

Establish both a known-finger success and an unrelated-finger failure through
standalone fprintd verification before considering PAM. Verify GNOME and sudo
separately. If the stock `fprintd` profile is adopted through `pam-auth-update`,
review the generated stack and test password fallback in a separate session
with a recovery shell already open. Keep `pam_unix` and any enabled
`pam_sss` profile active.

## Removal

For an installed instance, run `sudo ./uninstall.sh`. On Ubuntu it rebuilds
existing initramfs images after removing the DKMS registrations and boot
configuration. It removes the T2Touch systemd override and D-Bus policy so the
vendor service is available for D-Bus activation. Any manually enabled Ubuntu
fingerprint PAM profile must be handled through `pam-auth-update` separately.
The uninstaller preserves biometric state and the protected credential, and
leaves a pinned resident SEP module in place until the next kernel start.

This uninstaller owns both T2Touch DKMS package names. For a manually staged
DKMS-only setup, review what was installed before invoking it.

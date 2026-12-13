# MacBookAir8,2 on Ubuntu 24.04 LTS

**Working on one Linux-only 2019 Intel MacBook Air with the Ubuntu port.**
The contributor enrolled a fingerprint, verified it through `fprintd`,
unlocked an existing GNOME session repeatedly and approved a graphical
`pkexec` prompt with Touch ID. This setup required local changes beyond
the upstream release. The Ubuntu installer remains experimental.

Keep password authentication available. Read the
[macOS safety warning](../README.md#macs-that-also-run-macos) before
considering installation. This report covers a machine running only Linux
at the time of provisioning and testing.

## Tested configuration

| Component | Observed value |
| --- | --- |
| Model | MacBookAir8,2 (2019 Intel MacBook Air, Apple T2) |
| Distribution | Ubuntu 24.04.5 LTS (Noble), x86-64 |
| Kernel | `7.3.8-1-t2-noble` with a separately packaged `macsmc_acpi` boot-state publisher |
| Firmware | bridgeOS 11.0 build `24P6005`, EFI `2103.160.2.0.0` |
| T2Touch | Ubuntu port based on `5934b05a98ad38b6ecead152c1fabfc4df0486b0` |
| SEP transport | `t2-sep-transport/0.1.0` with the base revision's transport source and UAPI |
| Desktop | GNOME Shell 46 on Wayland |
| System bus | `dbus-broker` supplying a `ProcessFD` for caller validation |

## What worked

| Check | Observation |
| --- | --- |
| First run | Linux created its own identity using creation version 5. Setup reached `mapping-ready`, and `fprintd-list` found the reader with an empty inventory. |
| Enrollment | After the logind compatibility fix, enrollment completed and `fprintd-list` showed one enrolled finger. |
| Standalone verification | An enrolled finger returned `verify-match` through `fprintd`. |
| GNOME screen lock | The user returned to the running desktop with a fingerprint on repeated attempts. Password unlock also worked. |
| Graphical administration | The user confirmed Touch ID approval through `pkexec` with a local Polkit PAM configuration. |

## What the setup required

- The kernel's SMC driver needed a boot-state publisher. An initial
  `response-received:3` stopped setup. A coordinated T2 and host restart
  produced `response-received:1` before provisioning. All firmware checks
  stayed in place. The observed creation version applies only to the
  tested firmware. Do not select it by Mac model.
- The Ubuntu port used `initramfs-tools`, a Python 3 virtual environment,
  the native multiarch PAM directory and a private IPv6 link on the Apple
  CDC-NCM interface. The loader needed Ubuntu's `modprobe` path and the
  account validator needed to recognize the dedicated `shadow` group.
- Enrollment initially stopped because Noble's `systemd-inhibit` lacked
  the requested JSON output. Querying logind's `ListInhibitors` preserved
  the sleep-blocking, ownership and process checks. Enrollment then worked.

## Limits

The positive verification result has no recorded unrelated-finger control
for this report. First login at the GDM greeter, terminal `sudo`, suspend
and resume, cold-boot retention, deletion and recovery remain unqualified.
Screen lock and display wake exercise a different path from system suspend.

The results cover a combined local port. Fresh installation, upgrade and
removal with the proposed Ubuntu installer still need independent testing.
The separate kernel package, system bus selection, Polkit PAM configuration
and GNOME responsiveness changes remain host-specific. See the
[compatibility criteria](COMPATIBILITY.md) for reporting other configurations.

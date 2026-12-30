# MacBookAir9,1 on Omarchy with macsmc

On one Linux-only 2020 Intel MacBook Air, T2Touch created an identity with
the default version 5 and enrolled one finger. Verification accepted that
finger, rejected a different finger, then accepted the enrolled finger again.
A fingerprint unlock returned to a responsive Omarchy desktop.

The [earlier MacBookAir9,1 report](https://github.com/macintog/t2touch/blob/5934b05a98ad38b6ecead152c1fabfc4df0486b0/docs/MACBOOKAIR9_1.md)
records a version 5 failure and a version 4 success on bridgeOS 23P2048.
The two reports don't establish what caused the difference or justify
choosing a creation version by model.

## Test setup

| Component | Value |
| --- | --- |
| Distribution | Omarchy 4.6.3-1 |
| Kernel | `7.3.6-arch1-5-t2` with built-in `macsmc-acpi` |
| Firmware string from DMI | `iBridge 24.16.6005.0.0,0` |
| T2Touch base | `5934b05a98ad38b6ecead152c1fabfc4df0486b0` |
| Boot-state publisher | [PR #45](https://github.com/macintog/t2touch/pull/45) at `b5e525894dad710421680d70531573bd4900ff2b` |
| Private runtime directory | [One commit from PR #26](https://github.com/macintog/t2touch/commit/cfeb91726aa1fca20529c44b24c668eee7ca0cd6) |
| PAM scripts present but skipped | [PR #35](https://github.com/macintog/t2touch/pull/35) at `708512f6f47c6fba7b2efd33c48f4930e00c20a8` |
| Local changes | Pinned PyAV 18.1.1 and added an option to skip the core installer's PAM step |

No macOS installation, exported credentials or imported fingerprints were
used. The firmware string above is the value reported by DMI. The bridgeOS
build was not independently verified.

## What worked

The baseline `applesmc` module failed to compile against this kernel after
removal of the `acpi_driver` interface. With the changes above, the macsmc
boot-state publisher and T2 transport built. The publisher reported
`response-received:1` and first-run activation completed.

Before enrollment, verification returned `NoEnrolledPrints`. After a normal
reboot the publisher again reported response 1, the service started
automatically and the inventory was still empty.

After `t2-touchid-enroll`, the inventory contained one print. Three separate
runs of `t2-touchid-verify` gave these results in order.

| Finger | Result | Exit status |
| --- | --- | --- |
| Enrolled | `verify-match` | 0 |
| Different, unenrolled | `verify-no-match` | 1 |
| Enrolled | `verify-match` | 0 |

Omarchy's stock lock helper added the fingerprint PAM service. The existing
password, login and sudo PAM files remained byte-for-byte unchanged. During
one secure screen lock, the Quickshell helper that started the
`omarchy-lock-fingerprint` session logged successful authentication.
The shell then unlocked and the compositor responded to a display query.
No recovery action was needed.

## Limits

The reboot preceded enrollment. Persistence across a later reboot or cold
T2 reset, live password fallback, suspend/resume, additional fingers,
deletion and recovery remain untested. The final doctor check reported
19 passes and one deep-sleep warning. This run did not exercise the Omarchy
installer wrapper, sudo or PolicyKit fingerprint authentication, or recovery
from [fingerprint lockout](https://github.com/macintog/t2touch/issues/48).

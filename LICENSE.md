# Licence requirements: plugin-platform-ebpf

What the licences of this repository, and of what it uses, ask of anyone who copies, ships or runs it.

## This repository's code

Everything in this repository that is not listed under the next heading is Liminal's own code, released under the
BSD Zero Clause License (0BSD, SPDX `0BSD`). The full text is in [LICENSE](LICENSE). In short: use it for anything,
copy it, change it, ship it or sell it, with or without credit. There are no conditions, and there is no warranty.

The copyright holder (the Liminal authors, pcxmac-dev) may release future versions under a stricter licence if that
is ever needed. Every version already released stays 0BSD: what you have under 0BSD, you keep under 0BSD.

Outside contributions are accepted only under 0BSD, on terms that keep that freedom: by sending one, you release it
under 0BSD and agree that the copyright holder may release later versions, your contribution included, under a
stricter licence.

## Third-party parts in this repository

None. The bpftrace scripts it runs are liminal-libs' (`liminal_libs/ebpf/scripts`), listed in that repository.

## Dependencies (installed, not included)

- **liminal-libs** (`liminal-libs>=1.66.0`): Liminal's own library (pcxmac-dev/liminal-libs). It is 0BSD under the same decision (D21) as this repository. Its own bundled parts and dependencies are listed in its LICENSE.md.
- **pytest** (the `dev` extra, for the tests only; not needed to run the plugin): MIT.

These are installed by pip beside this package. None of them is included in this repository. They are notice-only: if you redistribute one, keep its licence notice with it.

## Software and services it drives

- **bpftool** (the libbpf / bpftool project), run through `sudo -n`: GPL-2.0 OR BSD-2-Clause.
- **bpftrace**, run through `sudo -n`: Apache-2.0.
- **The Linux kernel**'s `bpf(2)` and BTF, reached only through those tools: GPL-2.0 (its user-space interface is not a combined work).
- **libbpf**: LGPL-2.1 OR BSD-2-Clause. Not called by the plugin; it is inside bpftool, and its API is the yardstick of the Linux-vs-Windows comparison.
- **eBPF for Windows** (Microsoft): MIT.
- **Windows' own components** (Event Tracing for Windows (ETW)): part of Windows, under Microsoft's licence terms for your copy of Windows. Nothing is shipped.
- **Npcap** (`wpcap.dll`, Nmap Software), loaded into the platform's process through liminal-libs' `capture.py` (ctypes), and only if you installed it: **proprietary** (the Npcap License). Free on up to five computers (virtual machines and containers count). Copies used only with Nmap, Wireshark or Microsoft Defender for Identity are exempt, but a copy Liminal uses counts. Not on a system shared by more than five users. No redistribution, and its preamble asks special permission from the Nmap Project for use from other software. More than that needs a paid Npcap OEM licence. Liminal never ships Npcap. This is a real licence requirement on the Windows capture path, and it falls on whoever installs and uses Npcap.

bpftool and bpftrace are the target machine's own programs, run as separate processes; these are their upstream licences as published, not read from an installed copy.

None of this is shipped by Liminal. You install it, or the plugin installs it on your machine when you ask, and you accept its licence or terms. Liminal runs it as a separate program or talks to it through its API; nothing of it is copied into this repository or linked into its code (Npcap aside: liminal-libs loads your installed copy, as said above). So its licence puts no requirement on this repository's code. It binds whoever installs, runs or redistributes that software.

Liminal's master licence summary: https://github.com/pcxmac-dev/liminal/blob/main/LICENSES.md

# Python handoffs during FreeBSD ZFS host setup

PR #400 at `a4a9d6f` uses Ubuntu 24.04 to prepare the FreeBSD VM. Between
verifying AnyVM and launching it, the action installs QEMU through APT. Ubuntu
packages can select a separate system Python at that point. This trace uses
the action source and the original Ubuntu 24.04 amd64 release archives.
The dated versions below identify the inspected files. The runner image,
updates, installed hooks and actual invocations still need hosted evidence.
[Workflow](../../.github/workflows/bsd-smoke.yml) · [Local Python inventory](freebsd-zfs-python-inventory-2026-12-01.json)

## Action and package-manager handoffs

An offline command recorder exercised the patched action’s `install` function
with Linux, amd64, builder 2.2.9, sync disabled and caching disabled. All
filesystem probes and subprocess calls used fixture responses. The action
requested removal of the `99needrestart` hook, then requested an APT install
of `qemu-utils`, `qemu-system-x86` and `ovmf` with recommendations disabled.
An install result of zero completed that branch. A simulated exit of 100
selected one index refresh and a retry with identical install arguments.
[Pinned install function](https://github.com/vmactions/freebsd-vm/blob/811efaaac0668df8bfb8308c3ec997b5ab50037b/index.js#L553-L741)

| When the packaged hook can run | Python handoff | What the source selects next |
| --- | --- | --- |
| After a dpkg operation, or after a successful index refresh, with `99update-notifier` installed | `update-motd-updates-available` checks its stamp and APT state. When a refresh is due it runs `apt-check`, a symlink to `apt_check.py`. | The script imports `apt`, `apt_pkg` and `distro_info`. Its phased-update branch also tries `UpdateManager.Core.UpdateList`. |
| After a successful index refresh, with `50command-not-found` installed, a writable database directory and the helper present | `/usr/lib/cnf-update-db` uses `/usr/bin/python3`. | With matching index files it invokes `CommandNotFound.db.creator.DbCreator`. While filling the database, that code calls the native `apt-helper cat-file` and parses records with `apt_pkg`. |
| Before the index refresh, with the Ubuntu Pro hook installed, root privileges and a systemd runtime | The hook asks systemd to start `apt-news.service` and `esm-cache.service` asynchronously. Their unit files explicitly invoke `/usr/bin/python3` with `apt_news.py` and `esm_cache.py`. | APT news checks configuration and cache age before updating. The ESM helper calls `uaclient.apt.update_esm_caches`. |
| When dpkg configures `update-notifier-common` or delivers its `/usr/share/package-data-downloads` trigger | The maintainer script invokes the Python `package-data-downloader`. | It reads package records, can call native `apt-helper download-file` and can invoke a record’s declared script. The three explicitly requested package archives contained no member under the trigger directory. The full resolved transaction can differ. |

The five Python entry scripts named in these four rows have no direct
`poplib` or `imaplib` import in their syntax trees. This observation covers
their explicit imports. Native extensions, metadata-selected programs and
the modules loaded by a live service remain outside it. Package configuration
can also launch bytecode tools. For example, `python3-commandnotfound` checks
for `py3compile` during configuration, and the release’s `py3compile` is a
system-Python script. [Update notifier](https://archive.ubuntu.com/ubuntu/pool/main/u/update-notifier/update-notifier-common_3.192.68build3_all.deb) · [Command-not-found hook](https://archive.ubuntu.com/ubuntu/pool/main/c/command-not-found/command-not-found_23.04.0_all.deb) · [Database builder](https://archive.ubuntu.com/ubuntu/pool/main/c/command-not-found/python3-commandnotfound_23.04.0_all.deb) · [Ubuntu Pro client](https://archive.ubuntu.com/ubuntu/pool/main/u/ubuntu-advantage-tools/ubuntu-pro-client_31.2.3_amd64.deb)

## Artifact identity

The Noble `InRelease` signature verified with Ubuntu Archive Automatic Signing
Key (2018), fingerprint `F6ECB3762474EDA9D21B7022871920D1991BC93C`. Its SHA-256
for `main/binary-amd64/Packages.xz` was
`2a6a199e1031a5c279cb346646d594993f35b1c03dd4a82aaa0323980dd92451`.
Archive sizes and SHA-256 digests matched that index before inspection of
data and control members. No Ubuntu package, hook or service was executed.
[Signed release metadata](https://archive.ubuntu.com/ubuntu/dists/noble/InRelease) · [Package index](https://archive.ubuntu.com/ubuntu/dists/noble/main/binary-amd64/Packages.xz)

| Release artifact | Verified member |
| --- | --- |
| `python3-minimal 3.12.3-0ubuntu1` | `/usr/bin/python3` is a symlink to `python3.12`. |
| `python3.12-minimal 3.12.3-1` | The amd64 ELF executable has SHA-256 `359ca926ba4596147d7d558c1e0cbf6a5784f5475d7e8bf0a55d9d7c4fa7106c`. |
| `python3-apt 2.7.7ubuntu1` | The CPython 3.12 amd64 `apt_pkg` extension has SHA-256 `37dbb84f2ebda93c2c9ff7acea885a0d83038302ffd7f08d9a647a439321ea23`. |

## Other workflow entrypoints

Both checkouts use the same Node 24 bundle for the main and post steps. The
main path delegates to Git, with a REST archive fallback that uses tar on
Linux. The artifact publisher’s Node 24 bundle selects its ZIP stream and
zlib for this job’s `archive: true` input. These reviewed paths contain no
explicit Python launch. Git configuration, external tools and installed
system hooks remain environment-dependent. [Checkout bundle](https://github.com/actions/checkout/blob/3d3c42e5aac5ba805825da76410c181273ba90b1/dist/index.js) · [Upload bundle](https://github.com/actions/upload-artifact/blob/cf430e030ddbb5b0abf93d22962f4752f3646cd9/dist/upload/index.js)

Of the patched FreeBSD action’s five AnyVM call sites, download verification
and the initial launch apply on the successful ZFS path. SSH transport skips
the telnet attach, disabled caching skips the prepared-cache reboot, and
disabled copyback skips the pull. The pinned action tree also contains no
`hooks/onStarted.sh` to send to the guest. The collector’s subsequent guest
reboot remains part of hosted qualification. [Action patch](../../tools/hosted-freebsd/verify-anyvm.patch) · [Pinned action tree](https://github.com/vmactions/freebsd-vm/tree/811efaaac0668df8bfb8308c3ec997b5ab50037b)

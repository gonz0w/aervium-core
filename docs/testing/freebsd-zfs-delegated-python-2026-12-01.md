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

## Transitive imports of the five Ubuntu hooks

None of the five roots has a resolved path to `poplib` or `imaplib` in the
Noble amd64 release packages examined. Both modules are present in
`libpython3.12-stdlib`. Other mail-related imports do occur. For example,
`debian.deb822` imports `email.utils` for date handling, and all five broad
source traversals reach `apport.ui`, which imports `smtplib` and catches
`SMTPConnectError`. This is local source evidence for issue #76. The hosted
image's installed package revisions and the modules actually loaded during
the ZFS workflow remain unverified.

| Entry script | Example of a resolved dependency | Python source nodes | Native or built-in modules | Unresolved names |
| --- | --- | ---: | ---: | ---: |
| `apt_check.py` | The optional phased-update import reaches `UpdateManager.Core.UpdateList`, then `gi.repository.Gio`. The packaged Gio typelib names GObject, GModule and GLib. PyGObject supplies the Gio Python override and native `_gi` module. | 1,001 | 96 | 31 |
| `cnf-update-db` | `CommandNotFound.db.creator` imports `apt_pkg` and `sqlite3`. The latter reaches `sqlite3.dbapi2` and the native `_sqlite3` extension. | 994 | 96 | 31 |
| `apt_news.py` | Ubuntu Pro configuration reads YAML through `uaclient.yaml.safe_load`. The HTTP package also contains a conditional `pycurl` import for proxy handling. | 1,109 | 97 | 32 |
| `esm_cache.py` | `uaclient.apt.update_esm_caches` uses the APT bindings. Its module also reaches the shared Ubuntu Pro configuration and HTTP dependencies. | 1,108 | 97 | 32 |
| `package-data-downloader` | `debian.deb822` imports `debian.debian_support`, `email.utils` and optionally `apt_pkg`. The downloader separately imports `debconf`. A record's declared script is an external handoff. | 998 | 96 | 32 |

The [import graph](freebsd-zfs-ubuntu-hook-imports-2026-12-01.json) records
the two signed-index digests, all 77 archive versions and SHA-256 digests,
and the package member behind each resolved file. Start at a named root and
follow its outgoing edges, visiting each module once. Each node records
`[artifact, outgoing edges, computed import calls]`. A file artifact names its
archive member path, package and SHA-256. Other artifacts are marked
`builtin-symbol`, `namespace` or `unresolved`. An additional `site` root
records shared interpreter startup, including the packaged `sitecustomize`
and Apport exception hook.

The traversal follows absolute and relative imports, package initializers,
resolvable from-list children and literal module-loader calls. It includes
imports in uncalled functions, optional dependencies, platform fallbacks
and type-checking branches. It also follows selected package-defined
lookups, including GI typelib dependencies and overrides, Ubuntu Pro's
20 API registry targets, the packaged keyring backend entry points, and
Apport's stock Ubuntu backend and crash database configuration. A local
positive control reached both advisory modules through indirect imports.
A quoted import and a literal false branch produced no edge.

Computed loader calls are recorded by module and source line. Runtime
values can select additional plugins, GI overrides, site customization,
Apport hooks and scripts from package records. Native modules are terminal
nodes. The graph cannot determine what these components load, which
optional packages a hosted image installs, or which branches its APT
transaction takes. [Noble universe package index](https://archive.ubuntu.com/ubuntu/dists/noble/universe/binary-amd64/Packages.xz)

## Native libraries reached from the five hooks

The five Python source traversals identify 40 file-backed ELF extensions.
Their `DT_NEEDED` entries name 22 distinct libraries directly and 72 when
followed recursively. Every name in that traversal resolves to a Noble amd64
release file with the matching `DT_SONAME`. For example, `apt_pkg` links
to `libapt-pkg.so.6.0`, `_sqlite3` links to `libsqlite3.so.0`, and
`gi._gi` links to GLib, GObject, GIRepository and libffi.
[ELF dependency graph and package identities](freebsd-zfs-ubuntu-hook-elf-2026-12-01.json)

| Hook source traversal | File-backed extensions | Direct library names | Libraries including transitive dependencies |
| --- | ---: | ---: | ---: |
| `apt_check.py`, `cnf-update-db`, `package-data-downloader` (each) | 39 | 21 | 49 |
| `apt_news.py`, `esm_cache.py` (each) | 40 | 22 | 72 |

Ubuntu Pro's optional `pycurl` branch accounts for the difference. Its
extension links to `libcurl-gnutls.so.4`, which in turn names GnuTLS,
LDAP and Kerberos libraries among its dependencies. The graph includes
optional source branches even when a given APT transaction skips them.

The inventory pins the preceding Python graph by SHA-256. It uses the same
two release-index digests to verify the 78 archive identities, then matches
the 40 extension member hashes to the Python graph. To inspect a member
without loading it, use `objdump -p` for its dynamic section and
`objdump -T` for its dynamic symbols. Follow each `needed` name to the
corresponding entry under `libraries`. Each entry gives the lookup path,
resolved archive member, package and member SHA-256. The `roots` field
contains the extensions for each hook. Built-ins have no separate extension
file and are outside these counts.

Twenty-three extensions have undefined dynamic symbols beginning with
`PyImport_` or `_PyImport_`, including `gi._gi` and `pycurl`. These
symbol references do not identify the Python module selected at runtime.
The `dynamic_loader` field lists undefined references to `dlopen`,
`dlmopen`, `dlsym` or `dlvsym`. They appear in `_ctypes` and eight
libraries, including SQLite and OpenSSL's `libcrypto`. Callbacks, plugins,
loader configuration and installed library versions can change what a live
process loads. The hosted inventory and POP/IMAP reachability through
runtime-selected code remain open.

## How the Python loaders choose module names

The [loader inventory](freebsd-zfs-ubuntu-hook-loaders-2026-12-01.json)
identifies the enclosing function, call expression and source of the module
name for all 61 computed calls recorded in the five hook graphs. They span
44 modules in 13 Noble archives. Each key gives the module and line in the
package member identified by the pinned Python graph. The original graph
counts syntactic calls, including branches in optional packages and test
helpers. The inventory adds source-level target information to those counts.

| Packaged call | What determines the target |
| --- | --- |
| Requests compatibility imports | The loop imports only `urllib3` and `idna`. The separate `chardet` import is explicit. |
| Ubuntu Pro API dispatch | The dispatcher checks the requested endpoint against 20 packaged names before importing under `uaclient.api`. It parses endpoint option data after that import. |
| Ubuntu Pro configuration | Its YAML wrapper calls `yaml.safe_load`, which selects `SafeLoader` and `SafeConstructor`. The two recorded imports in `yaml.constructor` require the unsafe branch of a different constructor. |
| Six compatibility imports | The stock lazy move tables name 52 distinct module targets on Python 3.12 Linux, including five `email.mime` modules. Extensions to the table through `add_move` depend on the caller. |
| Keyring and distribution entry points | A backend class can come from `PYTHON_KEYRING_BACKEND` or the configured `default-keyring`. Entry-point loaders parse their module names from installed distribution metadata. |
| Vendored `more_itertools.callback_iter` | The packaged constructor starts its loader expression with a zero-argument `__import__()`. With standard builtins it raises `TypeError` before evaluating the rest of that expression. This is a source observation about an optional helper. |

The inventory lists stock targets for eight call sites. None of those lists
names `poplib` or `imaplib`. The lists describe first-hop choices. They
include optional targets whose installation and downstream imports are
unverified. Other calls take names from the caller, environment, installed
metadata or exception state. The local sources establish neither the values
used on the hosted image nor a path from untrusted hook input to either
advisory module.

## Downstream imports of the stock loader targets

The eight loader lists name 82 distinct targets. Of these, 62 occur in each
of the three non-Pro hook traversals. The two Ubuntu Pro hooks also reach
the 20 API targets. None of the five expanded graphs has a resolved path
to `poplib` or `imaplib` in any of the three package cases below.
[Downstream import graph and artifact hashes](freebsd-zfs-ubuntu-hook-targets-2026-12-01.json)

| Cython package in the model | Stock targets resolved across the five hooks | Module names added beyond the earlier graph |
| --- | ---: | ---: |
| Neither Cython package | 80 of 82 | 29 |
| `cython3 3.0.8-1ubuntu3` | 81 of 82 | 118 |
| `cython3-legacy 0.29.37-2ubuntu1` | 81 of 82 | 111 |

Both Cython packages provide different bytes at `Cython/Distutils/build_ext.py`.
The current package imports `cythonize` inside its build method. The legacy
package exports `old_build_ext` and also contains a method that imports
`cythonize`. The traversal includes those method bodies. Setuptools can
probe for Cython without invoking a build. The other unresolved stock
target, `xml.dom.DOMImplementation`, is the DOM registry's 4DOM option.
Its implementation was absent from the inspected modules in all three cases.

Two paths illustrate what the additional names represent. Six's
`email_mime_image` alias reaches `email.mime.image`, which imports MIME
encoding helpers. Its DBM aliases reach `_gdbm` and `_dbm`. The packaged
DBM selector also tries the pure-Python `dbm.dumb` backend. The two native
extensions link to GNU dbm and Berkeley DB respectively. Their release
library files, hashes and declared dependencies are recorded in the graph.

To reproduce a traversal, start with the pinned Python graph, apply the
`absent` section, then apply at most one Cython section. Replace node
records by module name and use the selected `added_edges` lists to augment
their outgoing imports. The roots and the unresolved stock targets are
reported separately for each case. The added-name count includes unresolved
imports. The traversal includes conditional source branches, follows the
packaged setuptools mapping for `distutils`, and records compiled modules
as terminal Python nodes. Optional imports such as NumPy and IPython,
runtime-selected names and imports performed inside native code remain
open. The hosted package selection and executed paths remain unobserved.

## Ubuntu release providers for unresolved imports

Across the five hooks and three Cython cases, the preceding graphs left
50 distinct import names unresolved in at least one case. Ubuntu’s signed
Noble amd64 file index contains Python module files for 14 of them. The
other 36, including the 4DOM option `xml.dom.DOMImplementation`, had
neither a matching module file nor an indexed descendant under the
searched import paths. The lookup also found the expected `poplib.py`
and `imaplib.py` in `libpython3.12-stdlib`. Their bytes matched the
earlier inventory. [Per-name provider evidence](freebsd-zfs-ubuntu-hook-providers-2026-12-01.json) · [Noble file index](https://archive.ubuntu.com/ubuntu/dists/noble/Contents-amd64.gz)

| Names found in the index | Verified release packages |
| --- | --- |
| `Cython.Distutils.build_ext` | Both `cython3` and `cython3-legacy` provide the file. The earlier package-absent case still applies. |
| `IPython.core`, `IPython.core.magic`, `IPython.paths`, `IPython.utils.path`, `IPython.utils.text` | `python3-ipython` |
| `imp`, `zombie_imp` | `python3-zombie-imp` supplies a compatibility module at `imp.py`. |
| `pygments`, `pygments.formatters`, `pygments.lexers` | `python3-pygments` |
| `lxml`, `numpy`, `pythran` | `python3-lxml`, `python3-numpy`, `python3-pythran`, respectively |

The lookup compared both compressed and uncompressed file-index digests
with the signed release. It searched `/usr/lib/python3/dist-packages` and
`/usr/lib/python3.12`, including `lib-dynload`, for module files and
package initializers. It checked `.py`, adjacent `.pyc`, and CPython 3.12
amd64, stable ABI and plain shared-object suffixes. The 36 misses describe
these paths in the original release. Updates, local installs, alternate
search paths and runtime importers can give different results.

The six optional provider packages beyond Cython contain 1,148 Python
source files in those directories. All parsed successfully. None directly
imports either advisory module by an import statement or a recognized
literal call to `__import__` or `importlib.import_module`. For each matched
file the evidence lists the import expressions’ module names, including
relative bases. The per-package manifest digest hashes sorted lines of
the form `<file SHA-256>  <archive path>` with a trailing newline per file.

One runtime choice can be narrowed further. Pygments discovers lexer
plugins through the `pygments.lexers` entry-point group. The inspected
IPython archive advertises three lexer names in that group, all pointing
to `IPython.lib.lexers`. The source scan includes that module. Other
plugins, transitive dependencies outside these packages, native code and
the actual hosted installation still require evidence under issue #76.

## What published Ubuntu runner images contain

The FreeBSD job on `main` at `d1727e1` reported Ubuntu 24.04.5 and runner
image version `20260927.320.1` on October 3. Its setup log linked the image
release `ubuntu24/20260927.320`. APT installed 17 packages, including
`qemu-system-x86` and `qemu-utils` at `1:8.2.2+ds-0ubuntu1.18` and `ovmf`
at `2024.02-2ubuntu0.9`. The printed dpkg triggers were for
`hicolor-icon-theme`, `libc-bin` and `man-db`. The log does not identify
which Python hooks ran. This job used the earlier FreeBSD action. A
December 1 query for BSD workflow runs on PR #400’s branch returned zero.
[Historical job](https://github.com/gonz0w/aervium-core/actions/runs/37141754932/job/111257476060) · [Historical workflow](https://github.com/gonz0w/aervium-core/blob/d1727e177a58bfe0cd5da01c4352fb3ddee1b676/.github/workflows/bsd-smoke.yml)

The table compares the original Noble hook graph with the SPDX file records
for that runner-image release and a later published Ubuntu 24.04 image.
It counts each of the 1,194 distinct file paths across the five hook roots
once. Each downloaded SBOM archive matched the SHA-256 on its GitHub release
asset. [September image release](https://github.com/actions/runner-images/releases/tag/ubuntu24%2F20260927.320) · [November image release](https://github.com/actions/runner-images/releases/tag/ubuntu24%2F20261122.23)

| Runner-image release | Same SHA-256 as Noble | Different SHA-256 | No file record at that path |
| --- | ---: | ---: | ---: |
| `20260927.320` | 964 | 150 | 80 |
| `20261122.23` | 956 | 158 | 80 |

Both images record the Noble hashes for `apt_check.py`, `cnf-update-db`,
`package-data-downloader`, `poplib.py` and `imaplib.py`. Both record
`python3.12-minimal` at `3.12.3-1ubuntu0.17` and the same SHA-256 for
`/usr/bin/python3.12`. A workflow invocation of `python3` can select an
interpreter through `PATH`; the SBOM does not observe that choice.

The Ubuntu Pro package changed from `37.2ubuntu~24.04.1` to `38ubuntu0~24.04`
between images. The two image releases nevertheless agree byte-for-byte on
`apt_news.py` and `esm_cache.py`. Both scripts differ from original Noble.
The November package supplied both image-matching scripts for static
inspection. APT news checks whether news is enabled and how recently the
APT cache changed before calling `update_apt_news`. The ESM script calls
`update_esm_caches`. Neither directly imports either advisory module. The
changed downstream file hashes still require review before applying the
earlier transitive result to either image.

The [image comparison](freebsd-zfs-ubuntu-runner-images-2026-12-01.json)
records per-hook totals, selected system package versions, the verified
script imports and each path where the file comparison differs from Noble
or lacks a record. The two hash columns follow the release tags in the file.
Null means no matching record. The package comparison uses the system dpkg
database. It does not cover other Python environments, job-time installs
or the future image selected for PR #400.

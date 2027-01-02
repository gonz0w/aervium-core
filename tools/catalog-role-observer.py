#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build/check the isolated private observer driver in a copied, isolated module workspace."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "tools/qualification/catalog-role-observer"
# Explicit source inventory: new inputs require reviewed builder/source receipts.
CORE = (
    'LICENSE',
    'docs/milestones/M2-bootstrap-control-plane/catalog-installed-fixture-custody-vectors-v1.json',
    'internal/catalogbytes/bytes.go',
    'internal/catalogbytes/bytes_test.go',
    'internal/catalogprocess/arrival_test.go',
    'internal/catalogprocess/child_bootstrap.go',
    'internal/catalogprocess/child_bootstrap_test.go',
    'internal/catalogprocess/child_custody.go',
    'internal/catalogprocess/child_custody_freebsd_amd64.go',
    'internal/catalogprocess/child_custody_test.go',
    'internal/catalogprocess/child_custody_unsupported.go',
    'internal/catalogprocess/child_entry.go',
    'internal/catalogprocess/child_entry_freebsd_amd64.go',
    'internal/catalogprocess/child_entry_freebsd_amd64_test.go',
    'internal/catalogprocess/child_entry_unsupported.go',
    'internal/catalogprocess/child_entry_unsupported_test.go',
    'internal/catalogprocess/child_observer.go',
    'internal/catalogprocess/child_observer_test.go',
    'internal/catalogprocess/child_sources.go',
    'internal/catalogprocess/child_sources_test.go',
    'internal/catalogprocess/child_worker.go',
    'internal/catalogprocess/child_worker_freebsd_amd64.go',
    'internal/catalogprocess/child_worker_test.go',
    'internal/catalogprocess/child_worker_unsupported.go',
    'internal/catalogprocess/client.go',
    'internal/catalogprocess/client_test.go',
    'internal/catalogprocess/controller.go',
    'internal/catalogprocess/controller_schedule_test.go',
    'internal/catalogprocess/controller_test.go',
    'internal/catalogprocess/entry_refusal_test.go',
    'internal/catalogprocess/fd_measurement_exec_test.go',
    'internal/catalogprocess/fd_measurement_freebsd_amd64_test.go',
    'internal/catalogprocess/fd_measurement_gate_test.go',
    'internal/catalogprocess/fd_table.go',
    'internal/catalogprocess/fd_table_freebsd_amd64.go',
    'internal/catalogprocess/fd_table_test.go',
    'internal/catalogprocess/fd_table_unsupported.go',
    'internal/catalogprocess/fd_table_unsupported_test.go',
    'internal/catalogprocess/fixture.go',
    'internal/catalogprocess/fixture_owner.go',
    'internal/catalogprocess/fixture_protocol.go',
    'internal/catalogprocess/fixture_protocol_test.go',
    'internal/catalogprocess/fixture_test.go',
    'internal/catalogprocess/full_controller_test.go',
    'internal/catalogprocess/full_entry_test.go',
    'internal/catalogprocess/full_installed_test.go',
    'internal/catalogprocess/full_postgres_freebsd_amd64_test.go',
    'internal/catalogprocess/full_profile_test.go',
    'internal/catalogprocess/full_root_freebsd_amd64_test.go',
    'internal/catalogprocess/full_root_unsupported_test.go',
    'internal/catalogprocess/inherited_packet.go',
    'internal/catalogprocess/inherited_packet_freebsd_amd64.go',
    'internal/catalogprocess/inherited_packet_freebsd_amd64_test.go',
    'internal/catalogprocess/inherited_packet_test.go',
    'internal/catalogprocess/inherited_packet_unsupported.go',
    'internal/catalogprocess/inherited_packet_unsupported_test.go',
    'internal/catalogprocess/installed_bytes.go',
    'internal/catalogprocess/installed_role_profile_test.go',
    'internal/catalogprocess/installed_seed.go',
    'internal/catalogprocess/installed_sources.go',
    'internal/catalogprocess/installed_sources_freebsd_amd64.go',
    'internal/catalogprocess/installed_sources_freebsd_amd64_test.go',
    'internal/catalogprocess/installed_sources_test.go',
    'internal/catalogprocess/installed_sources_unsupported.go',
    'internal/catalogprocess/installed_sources_unsupported_test.go',
    'internal/catalogprocess/installed_stream.go',
    'internal/catalogprocess/installed_target.go',
    'internal/catalogprocess/installed_test.go',
    'internal/catalogprocess/observer.go',
    'internal/catalogprocess/observer_admission.go',
    'internal/catalogprocess/observer_socket.go',
    'internal/catalogprocess/observer_socket_freebsd_amd64.go',
    'internal/catalogprocess/observer_socket_freebsd_amd64_test.go',
    'internal/catalogprocess/observer_socket_test.go',
    'internal/catalogprocess/observer_socket_unsupported.go',
    'internal/catalogprocess/observer_socket_unsupported_test.go',
    'internal/catalogprocess/packet_ancillary.go',
    'internal/catalogprocess/packet_ancillary_test.go',
    'internal/catalogprocess/packet_dialogue.go',
    'internal/catalogprocess/packet_dialogue_test.go',
    'internal/catalogprocess/packet_endpoint.go',
    'internal/catalogprocess/packet_endpoint_test.go',
    'internal/catalogprocess/packet_measurement_freebsd_amd64_test.go',
    'internal/catalogprocess/packet_measurement_gate_test.go',
    'internal/catalogprocess/packet_native_freebsd_amd64.go',
    'internal/catalogprocess/packet_native_freebsd_amd64_test.go',
    'internal/catalogprocess/packet_original.go',
    'internal/catalogprocess/packet_owner.go',
    'internal/catalogprocess/root_process.go',
    'internal/catalogprocess/root_process_freebsd_amd64.go',
    'internal/catalogprocess/root_process_test.go',
    'internal/catalogprocess/root_process_unsupported.go',
    'internal/catalogroles/queries/r00.sql',
    'internal/catalogroles/queries/r01.sql',
    'internal/catalogroles/queries/r02.sql',
    'internal/catalogroles/queries/r03.sql',
    'internal/catalogroles/query_text.go',
    'internal/catalogroles/roles.go',
    'internal/catalogroles/roles_test.go',
    'internal/catalogwire/transport.go',
    'internal/catalogwire/transport_test.go',
    'internal/catalogwire/wire.go',
    'internal/catalogwire/wire_test.go',
    'internal/catalogworker/arrival.go',
    'internal/catalogworker/arrival_test.go',
    'internal/catalogworker/frames.go',
    'internal/catalogworker/session.go',
    'internal/catalogworker/session_test.go',
    'internal/durableconfig/config.go',
    'internal/durableconfig/targets.go',
    'internal/databaseworker/testdata/catalog-invented-public.json',
    'internal/localidentity/capture.go',
    'internal/localidentity/capture_freebsd_amd64.go',
    'internal/localidentity/capture_unsupported.go',
    'internal/localidentity/inventory.go',
    'internal/localidentity/observations.go',
    'internal/localidentity/policy.go',
)
# Current production helpers now reference the fixed FULL profile. Preserve the
# historical explicit test inventory, add only reviewed production/SQL closure.
CORE = tuple(sorted(set(CORE) | {
    str(p.relative_to(ROOT))
    for package in ("catalogbytes", "catalogprocess", "catalogroles", "catalogscope", "catalogwire", "catalogworker", "durableconfig", "localidentity", "installerbinding")
    for p in (ROOT / "internal" / package).rglob("*")
    if p.is_file() and (p.suffix == ".sql" or (p.suffix == ".go" and not p.name.endswith("_test.go")))
}))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(destination):
    if destination.exists():
        raise ValueError("qualification workspace must be fresh")
    if TEMPLATE.is_symlink() or any(p.is_symlink() for p in TEMPLATE.rglob("*")):
        raise ValueError("qualification template symlink forbidden")
    shutil.copytree(TEMPLATE, destination)
    sources = {str(p.relative_to(ROOT)): digest(p) for p in TEMPLATE.rglob("*") if p.is_file()}
    for name in CORE:
        source = ROOT / name
        if not source.is_file() or source.is_symlink():
            raise ValueError("qualification source authority missing")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        assert digest(target) == digest(source)
        sources[name] = digest(source)
    (destination / "copied-source-manifest.json").write_text(json.dumps(sources, indent=2) + "\n")
    return sources


def environment():
    return dict(os.environ, PATH=str(ROOT / ".tools/go/bin") + ":" + str(ROOT / ".tools/bin") + ":" + os.environ.get("PATH", ""),
                GOTOOLCHAIN="local", GOENV="off", GOWORK="off", GOFLAGS="-mod=readonly -buildvcs=false", CGO_ENABLED="0", GOMAXPROCS="4",
                GOCACHE=str(ROOT / ".tools/go-build-cache"), GOMODCACHE=str(ROOT / ".tools/go-mod-cache"),
                STATICCHECK_CACHE=str(ROOT / ".tools/staticcheck-cache"), GOPROXY="https://proxy.golang.org", GOSUMDB="sum.golang.org")


def invoke(workspace, *args, capture=False, extra=None):
    env = environment()
    if extra:
        env.update(extra)
    command = [str(ROOT / ".tools/go/bin/go"), *args]
    result = subprocess.run(command, cwd=workspace, env=env, check=True, text=True, capture_output=capture)
    return result.stdout if capture else None


def decode_stream(text):
    decoder = json.JSONDecoder()
    result = []
    while text.strip():
        obj, end = decoder.raw_decode(text.lstrip())
        result.append(obj)
        text = text.lstrip()[end:]
    return result


def graph(workspace, output):
    admission = json.loads((ROOT / "docs/milestones/M2-bootstrap-control-plane/dependency-source-receipt-2026-10-10.json").read_text())
    accepted = {m["path"]: m for m in admission["modules"]}
    modules = decode_stream(invoke(workspace, "list", "-m", "-json", "all", capture=True))
    imported = decode_stream(invoke(workspace, "list", "-deps", "-json", "./internal/roleobserver", "./internal/catalogprocess", capture=True))
    runtime = {p["Module"]["Path"] for p in imported if p.get("Module") and not p["Module"].get("Main")}
    notices = []
    checked = []
    cache = Path(environment()["GOMODCACHE"])
    for mod in modules:
        if mod.get("Main"):
            continue
        if mod.get("Replace") or mod["Path"] not in accepted:
            raise ValueError("unadmitted worker module")
        expected = accepted[mod["Path"]]
        if mod["Version"] != expected["version"]:
            raise ValueError("unadmitted worker module version")
        archive = cache / "cache/download" / mod["Path"] / "@v" / (mod["Version"] + ".zip")
        if digest(archive) != expected["zip_sha256"]:
            raise ValueError("worker module archive mismatch")
        used = mod["Path"] in runtime
        entry = {"path": mod["Path"], "version": mod["Version"], "runtime_imported": used,
                 "zip_sha256": digest(archive), "license_spdx": expected["license_spdx"]}
        entry["notices"] = []
        for notice in expected["license_notice_files"]:
            source = Path(mod["Dir"]) / notice["path"]
            if digest(source) != notice["sha256"]:
                raise ValueError("worker license notice mismatch")
            entry["notices"].append({"path": notice["path"], "sha256": digest(source)})
            if used:
                notices.append(mod["Path"] + " " + mod["Version"] + " / " + notice["path"] + "\n" + source.read_text())
        checked.append(entry)
    forbidden = ("github.com/jackc/pgx/v5/pgxpool", "github.com/jackc/puddle/v2")
    if any(p["ImportPath"].startswith(forbidden) for p in imported):
        raise ValueError("unadmitted worker pool import")
    output.mkdir(parents=True, exist_ok=True)
    (output / "THIRD_PARTY_NOTICES.txt").write_text("\n\n".join(notices) + "\n")
    result = {"selected_external_modules": len(checked), "runtime_external_modules": len(runtime),
              "modules": checked, "imports": sorted(p["ImportPath"] for p in imported),
              "notices_sha256": digest(output / "THIRD_PARTY_NOTICES.txt")}
    (output / "effective-graph.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def verify(workspace, output):
    if invoke(workspace, "version", capture=True).strip() != "go version go1.27.5 " + invoke(workspace, "env", "GOHOSTOS", capture=True).strip() + "/" + invoke(workspace, "env", "GOHOSTARCH", capture=True).strip():
        raise ValueError("worker toolchain pin mismatch")
    invoke(workspace, "mod", "download", "all")
    invoke(workspace, "mod", "verify")
    checked = graph(workspace, output)
    shutil.copyfile(ROOT / "LICENSE", output / "LICENSE")
    files = list((workspace / "internal/catalogprocess").glob("*.go")) + list((workspace / "internal/roleobserver").rglob("*.go"))
    result = subprocess.run([str(ROOT / ".tools/go/bin/gofmt"), "-l", *map(str, files)], check=True, text=True, capture_output=True)
    if result.stdout:
        raise ValueError("observer formatting mismatch")
    invoke(workspace, "test", "./internal/roleobserver", "./internal/catalogprocess", "-count=1", "-v", "-timeout=3m", "-run=^(TestObserver|TestFixtureObserverDriver|TestDriverObserverChild|TestChildObserver|TestChildPGX|TestObserverSocket|TestFDTable|TestFDMeasurement|TestFull|TestInstalledRoleProfilePairs)")
    invoke(workspace, "test", "-race", "./internal/roleobserver", "./internal/catalogprocess", "-count=1", "-v", "-timeout=3m", "-run=^(TestObserver|TestFixtureObserverDriver|TestDriverObserverChild|TestChildObserver|TestChildPGX|TestObserverSocket|TestFDTable|TestFDMeasurement|TestFull|TestInstalledRoleProfilePairs)", extra={"CGO_ENABLED": "1"})
    invoke(workspace, "vet", "./internal/roleobserver", "./internal/catalogprocess")
    for tool, args in (("staticcheck", ["./internal/roleobserver", "./internal/catalogprocess"]),
                       ("gosec", ["-quiet", "./internal/roleobserver", "./internal/catalogprocess"]),
                       ("govulncheck", ["./internal/roleobserver", "./internal/catalogprocess"])):
        subprocess.run([str(ROOT / ".tools/bin" / tool), *args], cwd=workspace, env=environment(), check=True)
    # Native adapters are selected separately from host analysis, never executed.
    native = dict(environment(), GOOS="freebsd", GOARCH="amd64", CGO_ENABLED="0")
    invoke(workspace, "vet", "./internal/catalogprocess", extra=native)
    for tool in ("staticcheck", "gosec", "govulncheck"):
        args = ["-quiet"] if tool == "gosec" else []
        subprocess.run([str(ROOT / ".tools/bin" / tool), *args, "./internal/catalogprocess"], cwd=workspace, env=native, check=True)
    builds = []
    for goos, goarch in ((invoke(workspace, "env", "GOHOSTOS", capture=True).strip(), invoke(workspace, "env", "GOHOSTARCH", capture=True).strip()), ("freebsd", "amd64"), ("freebsd", "arm64")):
        for package in ("roleobserver", "catalogprocess"):
            prefix = "catalog-role-observer" if package == "roleobserver" else "catalog-child-observer"
            binary = output / (prefix + "-" + goos + "-" + goarch + ".a")
            invoke(workspace, "build", "-trimpath", "-buildmode=archive", "-o", str(binary), "./internal/" + package, extra={"GOOS": goos, "GOARCH": goarch})
            builds.append({"goos": goos, "goarch": goarch, "package": package, "artifact": binary.name, "cgo_enabled": False, "sha256": digest(binary), "native_executed": False, "artifact_kind": "library archive; not an installed executable"})
    test_binary = output / "catalog-child-observer-freebsd-amd64.test"
    invoke(workspace, "test", "-trimpath", "-c", "-o", str(test_binary), "./internal/catalogprocess", extra=native)
    builds.append({"goos": "freebsd", "goarch": "amd64", "package": "catalogprocess", "artifact": test_binary.name, "cgo_enabled": False, "sha256": digest(test_binary), "native_executed": False, "artifact_kind": "test binary; cross-compiled only, no native dispatch"})
    (output / "builds.json").write_text(json.dumps(builds, indent=2) + "\n")
    print(json.dumps({"qualification": "isolated observer library and authenticated child host integration; no installed executable or native execution", "runtime_external_modules": checked["runtime_external_modules"], "cross_builds": builds}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.prepare:
        prepare(args.prepare.resolve())
        return
    output = args.output.resolve() if args.output else ROOT / ".tools/catalog-role-observer-artifacts"
    with tempfile.TemporaryDirectory(prefix="catalog-role-observer-", dir=ROOT / ".tools") as temporary:
        workspace = Path(temporary) / "module"
        sources = prepare(workspace)
        output.mkdir(parents=True, exist_ok=True)
        (output / "copied-source-manifest.json").write_text(json.dumps(sources, indent=2) + "\n")
        (output / "builder-sha256.txt").write_text(digest(Path(__file__)) + "\n")
        verify(workspace, output)
        current = {str(p.relative_to(ROOT)) for p in TEMPLATE.rglob("*") if p.is_file()} | set(CORE)
        assert current == set(sources)
        assert all(digest(ROOT / name) == sha for name, sha in sources.items())
        (output / "copied-source-manifest.json").write_text(json.dumps(sources, indent=2) + "\n")


if __name__ == "__main__":
    main()

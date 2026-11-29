# M2 FreeBSD descriptor measurement candidate after durable bootstrap integration

This candidate binds the existing six-case descriptor measurement to the source
delivered by [Core PR #318](https://github.com/gonz0w/aervium-core/pull/318).
It is ready for source and artifact review. All native cases remain NOT_RUN.

- Canonical signed squash: `f00ca5544699c23ff471458d04294f97d5d3c54e`.
- CI-tested merge tree: `cbbc9c4ff6a7416990e17009328e3ebd6141ba53`.
  The [required CI run](https://github.com/gonz0w/aervium-core/actions/runs/46271235892)
  passed for that tree. Dependency review was skipped. It did not execute the
  newly bound FreeBSD artifact.
- Signed qualification anchor: `b5ee2c424ed28ff4e38da50a724de972745a3fb4`.
  This direct descendant preserves the canonical tree byte for byte and
  supplies the trusted local SSH signature required by the binding tool.
  Retain the signed anchor and the final reviewed descendant. A later squash
  does not replace their required ancestry.
- Two independent offline, compile-only builds from the clean anchor used
  fresh caches and output directories. Both candidate JSON files and both
  binary files were byte-identical.
- Both builds authenticated the archive and all 15,659 cached Go 1.27.4
  Darwin/arm64 compiler files before and after compilation. The artifact is
  a static FreeBSD/amd64 test binary with CGO disabled, 10,167,145 bytes,
  SHA-256 `28eea19c3ebeefa18b99f2243318029b9f78db88546e9ccf63179df7e0d28b8c`.
- The [new pin](../milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
  binds 210 repository inputs. Thirteen existing input hashes changed since
  the [previous pin](https://github.com/gonz0w/aervium-core/blob/f00ca5544699c23ff471458d04294f97d5d3c54e/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json).
  The build environment, compiler invocation, guest invocation and expected
  positive output remain the same. Historical pins and observations retain
  their original scope.

Follow the [measurement plan](../milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md)
and [Test Design](../milestones/M2-bootstrap-control-plane/catalog-fd-measurement-test-design-v1.md).
Required checks for the pin overlay and maintainer review must precede any
native attempt. The native attempt requires fresh, explicit approval of the
exact artifact on an admitted disposable FreeBSD/amd64 environment. It
requires independent confirmation of guest, process, transport, key and file
custody at teardown. Preserve failed and NOT_RUN cases and partial evidence.

Refs [Core #302](https://github.com/gonz0w/aervium-core/issues/302),
[Core #316](https://github.com/gonz0w/aervium-core/issues/316) and
[schema gate #110](https://github.com/gonz0w/aervium-core/issues/110).
The scope is the descriptor and exec measurement. Installed catalog, durable
identity runtime, PostgreSQL integration, browser, performance and release
acceptance remain open.

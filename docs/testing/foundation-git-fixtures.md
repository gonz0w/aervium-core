# Disposable Git fixture cleanup

The foundation tests copy the working tree into a temporary repository and run
real commits, DCO checks and repository validation. Each temporary repository
sets local `maintenance.auto=false` and `gc.auto=0` before any commit. These
settings override inherited global automatic-maintenance thresholds and apply
only to the disposable repository. Developer checkouts and product binaries are
unaffected.

[Conformance main run 37234655757](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37234655757)
failed while Python removed `.git/objects` after the committed-whitespace test:
`OSError: [Errno 39] Directory not empty`. The validation assertion itself passed.
A concurrent Git object writer is the likely cause; the historical run has no
Git process trace to prove which writer caused it. The latest Conformance main
[run 37243254238](https://github.com/gonz0w/bsdcloud-conformance/actions/runs/37243254238)
passed, but a successful rerun does not remove this race.

The new regression uses an isolated global Git configuration with automatic
maintenance enabled and `gc.auto=1`, then traces a real signed-off fixture commit.
The original fixture launches `git maintenance run --auto --detach` and fails
the regression locally. The corrected fixture must launch neither automatic
maintenance nor automatic GC, and its effective settings must override both
inherited values. The test retains normal strict temporary-directory cleanup;
there are no retries, ignored cleanup errors or detached-process sleeps.

Run the focused regression and the normal foundation checks with the pinned
development environment:

```sh
.tools/venv/bin/python3 -m unittest discover -s tools/tests -k commits_do_not_launch -v
make check lint test secrets
```

This regression checks the Git fixture lifecycle rather than IAM/STS behavior.
It adds no dependencies and changes no compatibility or release acceptance gate.
The recorded failure was on Ubuntu/Python 3.14.7/Git 2.55.0; the local launch
regression was observed on macOS/Python 3.14.7/Apple Git 2.54.0. Required CI also
checks the regression on its current Linux Git installation.

# Golden Compatibility Loop

1. Pin service API model and client/tool versions.
2. Create an allowlisted test case with bounded cost/destructive scope.
3. Run against AWS reference target.
4. Normalize nondeterministic values.
5. Run against Aervium.
6. Compare response shape/errors/lifecycle/pagination/tags/waiter convergence.
7. Record accepted deviation or fail compatibility.
8. Preserve the case as regression evidence.

Test outputs should be machine-readable enough to generate the public compatibility matrix.

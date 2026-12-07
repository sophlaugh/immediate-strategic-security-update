# Contributing

Use a topic branch and open a pull request against `main`. Include the platform,
Python version, expected behavior, and a reproducible check. Use synthetic input
and local fixtures for transport tests. Remove credentials and confidential
host details from reports.

Run the source regressions with `PYTHONPATH=src python -m unittest discover -s tests`
and check the repository resources with `python scripts/verify_resources.py`.
See the [release acceptance guide](docs/RELEASE-ACCEPTANCE.md) for Windows setup,
artifact tests, and release procedures. Use the [security policy](SECURITY.md)
for confidential vulnerability reporting.

Preserve the approved paper, graphics, attributions, and historical downloads.
Ask the author about reuse terms for material without an explicit license.

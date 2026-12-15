# Python (PyPI) fixture

Small Python projects that pin known-vulnerable releases (Django 3.2,
requests 2.19.1, Jinja2 2.10) in each manifest PiM reads: `poetry/`
(`poetry.lock`, plus a `requirements.txt` it supersedes), `uv/` (`uv.lock`),
`pipenv/` (`Pipfile.lock`) and `requirements/` (`requirements.txt`).

`mirror.json` is a hand-written mini OSV mirror. The `GHSA-*` records keep
the advisory ID, CVE alias and affected range of the PyPI package, with
shortened summaries; the `PIMTEST-*` records are synthetic decoys that must
not match. Every project must yield exactly the five `GHSA-*` IDs.

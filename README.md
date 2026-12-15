# credactor.dev

Static website and documentation for Credactor.

The site renders documentation directly from the `tool/` submodule at the pinned `v2.7.5` release tag and serves every asset from `credactor.dev` with zero third-party requests.

## Build and local preview

Create a Python virtual environment and install hash-pinned build dependencies:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-build.txt
```

Run tests, build `dist/`, and serve locally with `_headers` applied:

```bash
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python build.py
.venv/bin/python scripts/serve.py
```

Open `http://127.0.0.1:8000/`. To verify local response headers and `security.txt`, run `python3 scripts/check_live.py --url http://127.0.0.1:8000` while `serve.py` is running.

## Tool release bump checklist

When a new Credactor release ships:

1. Advance the `tool/` submodule to the new release tag.
2. Update `version`, `tag`, `sha`, `release_date`, and `pypi_json_url` in `site.toml`.
3. Run `python3 scripts/vendor.py` to refresh `vendor/` and `vendor/VENDOR.lock` with hash verification.
4. Run `.venv/bin/python -m unittest discover -s tests -v` and `.venv/bin/python build.py`.
5. Review the diff and open a pull request.

## Yearly security.txt rebuild

`build.py` writes `dist/.well-known/security.txt` with `Expires` set one year after the build date. Rebuild and redeploy at least once a year so the file stays valid. Run `.github/workflows/live.yml` (which checks that more than 60 days remain) manually or on a weekly schedule once the domain is live.

## Licence

The site source and text are licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

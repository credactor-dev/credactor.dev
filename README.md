# credactor.dev

Static website and documentation for Credactor.

The site renders documentation directly from the `tool/` submodule at the release tag pinned in `site.toml` and serves every asset from `credactor.dev` with no third-party requests.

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
4. Update the hand-written copy: the release summary, provider list, limits and sample report in `templates/home.html`, the sample report and list of omitted features in `templates/try.html`, the grep output in `templates/trust.html`, `MODULE_DESCRIPTIONS` in `build.py`, and `download_mb` in `site.toml`.
5. Run `.venv/bin/python -m unittest discover -s tests -v` and `.venv/bin/python build.py`.
6. Run the playground in a browser (dry run, then each fix mode) with `scripts/serve.py`.
7. Review the diff and open a pull request.

## Yearly security.txt rebuild

`build.py` writes `dist/.well-known/security.txt` with `Expires` set one year after the build date. Rebuild and redeploy at least once a year so the file stays valid. `.github/workflows/live.yml` checks every Monday that more than 60 days remain. You can also run it by hand.

## Licence

The site source and text are licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

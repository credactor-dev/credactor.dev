import os

# Generated in your browser. Not real.
github_pat = "%%GH%%"
aws_access_key = "%%AW1%%"
db_password = "%%PW1%%"

# Not secrets: a commit hash, an env lookup, a placeholder, an ignored line
commit = "%%SH%%"
password = os.environ["DB_PASSWORD"]
staging_password = "changeme"
legacy_token = "%%IG%%"  # credactor:ignore

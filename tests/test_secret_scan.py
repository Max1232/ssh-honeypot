"""scripts/secret_scan.sh against throwaway repos: documentation values only, no network."""
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "secret_scan.sh"
IP, IP2, ACCOUNT = "203.0.113.7", "198.51.100.9", "123456789012"
KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # split so this file never matches the key pattern itself
NOREPLY = "1+op@users.noreply.github.com"
TRAILER = "Co-" + "Authored-By: someone <x@example.invalid>"
WORD = "quokka"


def _env(email=NOREPLY, **extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "MY_IP", "AWS_", "SCAN_"))}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="op", GIT_AUTHOR_EMAIL=email,
               GIT_COMMITTER_NAME="op", GIT_COMMITTER_EMAIL=email)
    env.update(extra)
    return env


def _git(repo, *args, env=None):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env or _env())


def _commit(repo, files, msg="change", env=None):
    for name, data in files.items():
        p = repo / name
        if data is None:
            _git(repo, "rm", "-q", name, env=env)
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
        _git(repo, "add", name, env=env)
    _git(repo, "commit", "-q", "-m", msg, env=env)


def _words(repo, text=f"  {WORD}\r\n\n"):
    """The word list, beside the repo dir, never inside it."""
    p = repo.parent / "words.txt"
    p.write_text(text)
    return str(p)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    _git(r, "init", "-q", "-b", "main")
    _commit(r, {"README": "hello\n"}, "init")
    return r


def _scan(repo, my_ip=IP, source=None, **extra):
    if "SCAN_WORDS_FILE" not in extra:
        extra["SCAN_WORDS_FILE"] = _words(repo)
    env = _env(MY_IP=my_ip, AWS_ACCOUNT_ID=ACCOUNT, SCAN_SOURCE=str(source or repo), **extra)
    return subprocess.run(["bash", str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)


def test_clean_repo_passes(repo):
    r = _scan(repo)
    assert r.returncode == 0, r.stderr


def test_ip_in_old_commit_removed_later(repo):
    _commit(repo, {"cfg.txt": f"allow {IP}\n"})
    _commit(repo, {"cfg.txt": "allow nobody\n"})
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert IP not in r.stdout + r.stderr  # never echo the value


def test_comma_list_second_ip_found(repo):
    _commit(repo, {"cfg.txt": f"allow {IP2}\n"})
    assert _scan(repo, my_ip=f"{IP},{IP2}").returncode == 1


@pytest.mark.parametrize("bad", ["", "not-an-ip", "203.0.113.256", f"{IP},", "203.0.113"])
def test_bad_my_ip_is_usage_error(repo, bad):
    r = _scan(repo, my_ip=bad)
    assert r.returncode == 2
    assert not bad or bad not in r.stdout + r.stderr


def test_bad_account_id_is_usage_error(repo):
    env = _env(MY_IP=IP, AWS_ACCOUNT_ID="12345", SCAN_SOURCE=str(repo), SCAN_WORDS_FILE=_words(repo))
    r = subprocess.run(["bash", str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)
    assert r.returncode == 2


def test_key_in_binary_file(repo):
    _commit(repo, {"blob.bin": b"\x00\x01\xff" + KEY.encode() + b"\x00"})
    _commit(repo, {"blob.bin": None})
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert KEY not in r.stdout + r.stderr


def test_trailer_in_message(repo):
    _commit(repo, {"a.txt": "a\n"}, f"change\n\n{TRAILER}\n")
    assert _scan(repo).returncode == 1


def test_non_noreply_author(repo):
    _commit(repo, {"a.txt": "a\n"}, env=_env(email="x@example.invalid"))
    r = _scan(repo)
    assert r.returncode == 1
    assert "x@example.invalid" not in r.stdout + r.stderr


def test_budget_email_and_honeypot_ip(repo):
    _commit(repo, {"a.txt": "mail x@example.invalid\n"})
    assert _scan(repo, BUDGET_EMAIL="x@example.invalid").returncode == 1
    _commit(repo, {"a.txt": f"host {IP2}\n"})
    assert _scan(repo, HONEYPOT_IPS=IP2).returncode == 1


def test_key_file_path_ever_committed(repo):
    _commit(repo, {"certs/site.pem": "x\n"})
    _commit(repo, {"certs/site.pem": None})
    assert _scan(repo).returncode == 1


def test_value_in_working_tree_only(repo):
    (repo / "notes.txt").write_text(f"{ACCOUNT}\n")  # untracked, not committed
    assert _scan(repo).returncode == 1


def test_broken_source_is_not_clean(repo, tmp_path):
    r = _scan(repo, source=tmp_path / "missing")
    assert r.returncode != 0


def test_env_path_with_same_bytes_as_another_file(repo):
    _commit(repo, {"a.txt": "same\n", ".env": "same\n"})
    _commit(repo, {".env": None})
    assert _scan(repo).returncode == 1


def test_unpushed_local_commit_scanned_by_default(repo, tmp_path):
    origin = tmp_path / "origin.git"
    _git(tmp_path, "clone", "-q", "--bare", str(repo), str(origin))
    _git(repo, "remote", "add", "origin", str(origin))
    _git(repo, "fetch", "-q", "origin")
    _commit(repo, {"cfg.txt": f"allow {IP}\n"})  # local only, never pushed
    _commit(repo, {"cfg.txt": "allow nobody\n"})
    env = _env(MY_IP=IP, AWS_ACCOUNT_ID=ACCOUNT, SCAN_WORDS_FILE=_words(repo))  # no SCAN_SOURCE: the default path
    r = subprocess.run(["bash", str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)
    assert r.returncode == 1, r.stderr
    # and the default path is clean when nothing is wrong
    _git(repo, "reset", "-q", "--hard", "HEAD~2")
    _git(repo, "reflog", "expire", "--expire=now", "--all")
    r = subprocess.run(["bash", str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_dashed_ip_form(repo):
    _commit(repo, {"hosts.txt": "ec2-" + IP2.replace(".", "-") + ".compute-1.amazonaws.com\n"})
    assert _scan(repo, HONEYPOT_IPS=IP2).returncode == 1


def test_empty_author_email(repo):
    _git(repo, "commit", "-q", "--allow-empty", "-m", "x", "--author=op <>")
    assert _scan(repo).returncode == 1


def test_words_file_unset_is_usage_error(repo):
    env = _env(MY_IP=IP, AWS_ACCOUNT_ID=ACCOUNT, SCAN_SOURCE=str(repo))
    r = subprocess.run(["bash", str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)
    assert r.returncode == 2


def test_words_file_missing_is_usage_error(repo, tmp_path):
    assert _scan(repo, SCAN_WORDS_FILE=str(tmp_path / "nope.txt")).returncode == 2


def test_words_file_blank_is_usage_error(repo):
    assert _scan(repo, SCAN_WORDS_FILE=_words(repo, " \n\t\r\n\n")).returncode == 2


def test_word_in_old_commit_removed_later(repo):
    _commit(repo, {"notes.txt": f"built with {WORD}\n"})
    _commit(repo, {"notes.txt": "built\n"})
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert WORD not in (r.stdout + r.stderr).lower()


def test_word_in_commit_message_other_case(repo):
    _commit(repo, {"a.txt": "a\n"}, f"tidy with {WORD.capitalize()}")
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert "commit message" in r.stderr


def test_word_in_committed_path_name(repo):
    _commit(repo, {f"docs/{WORD}-notes.txt": "clean\n"})
    _commit(repo, {f"docs/{WORD}-notes.txt": None})
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert "path name" in r.stderr
    assert WORD not in (r.stdout + r.stderr).lower()


def test_word_in_untracked_file_name(repo):
    (repo / f"{WORD.upper()}.txt").write_text("clean\n")
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert "path name" in r.stderr
    assert WORD not in (r.stdout + r.stderr).lower()


def _clean_of(r, word=WORD):
    return word.lower() not in (r.stdout + r.stderr).lower()


@pytest.mark.parametrize("ref", [["branch", f"feature-{WORD}"], ["tag", f"v1-{WORD}"]])
def test_word_in_ref_name(repo, ref):
    _git(repo, *ref)
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert _clean_of(r)


def test_paths_with_word_are_redacted_in_other_findings(repo):
    _commit(repo, {f"{WORD}.txt": f"allow {IP}\n", f"{WORD}.pem": "x\n"})
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert _clean_of(r)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-000 file")
def test_unreadable_untracked_file_is_error(repo):
    p = repo / "secretname.txt"
    p.write_text("x\n")
    p.chmod(0)
    try:
        r = _scan(repo)
    finally:
        p.chmod(0o600)
    assert r.returncode == 2, r.stderr
    assert "secretname" not in r.stdout + r.stderr


def test_word_in_annotated_tag_message(repo):
    _git(repo, "tag", "-a", "v1", "-m", f"built with {WORD}")
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert _clean_of(r)


def test_word_in_author_name(repo):
    _commit(repo, {"a.txt": "a\n"}, env=_env(GIT_AUTHOR_NAME=WORD))
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert _clean_of(r)


def test_word_in_binary_blob_deleted_later(repo):
    _commit(repo, {"blob.bin": b"\x00\xff" + WORD.encode() + b"\x00"})
    _commit(repo, {"blob.bin": None})
    r = _scan(repo)
    assert r.returncode == 1, r.stderr
    assert _clean_of(r)


def test_word_with_regex_metacharacters_is_literal(repo):
    words = _words(repo, "a.b*c\n")
    _commit(repo, {"a.txt": "aXbbc\n"})
    assert _scan(repo, SCAN_WORDS_FILE=words).returncode == 0
    _commit(repo, {"a.txt": "a.b*c\n"})
    r = _scan(repo, SCAN_WORDS_FILE=words)
    assert r.returncode == 1, r.stderr
    assert _clean_of(r, "a.b*c")


def test_word_starting_with_dash(repo):
    words = _words(repo, "-dash\n")
    _commit(repo, {"a.txt": "x-dashy\n"})
    r = _scan(repo, SCAN_WORDS_FILE=words)
    assert r.returncode == 1, r.stderr
    assert _clean_of(r, "-dash")


def _utf8_locale():
    try:
        have = subprocess.run(["locale", "-a"], capture_output=True, text=True).stdout.split()
    except FileNotFoundError:
        return None
    return next((loc for loc in have if loc.lower() in ("c.utf8", "c.utf-8", "en_us.utf8", "en_us.utf-8")), None)


_UTF8 = _utf8_locale()


@pytest.mark.skipif(_UTF8 is None, reason="no UTF-8 locale")
def test_non_ascii_word_other_case_in_path(repo):
    words = _words(repo, "\u00fcber\n")
    _commit(repo, {"\u00dcBER.txt": f"allow {IP}\n"})
    r = _scan(repo, SCAN_WORDS_FILE=words, LC_ALL=_UTF8)
    assert r.returncode == 1, r.stderr
    out = r.stdout + r.stderr
    assert "\u00fcber" not in out and "\u00dcBER" not in out and "\\303" not in out


def test_backslash_word_in_untracked_file_name(repo):
    words = _words(repo, "quo\\kka\n")
    (repo / "quo\\kka.txt").write_text("clean\n")
    r = _scan(repo, SCAN_WORDS_FILE=words)
    assert r.returncode == 1, r.stderr
    assert "quo\\kka" not in r.stdout + r.stderr

"""Git helpers: commit the working tables and read a historical table.

Git is the storage + history layer. Each run becomes one commit, so any past
state is reachable with `git show <hash>:table.current`.
"""

import subprocess


def _run(args: list[str], cwd: str = ".") -> str:
    """Run a git command. Raise on failure with the stderr text."""
    result = subprocess.run(
        ["git"] + args,
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def is_repo(cwd: str = ".") -> bool:
    """True when cwd is inside a git working tree."""
    try:
        _run(["rev-parse", "--is-inside-work-tree"], cwd=cwd)
        return True
    except RuntimeError:
        return False


def init_repo(cwd: str = ".") -> None:
    """Create a git repo if one does not exist yet.

    Set a local identity so commits work without global git config.
    """
    if not is_repo(cwd):
        _run(["init"], cwd=cwd)
    _run(["config", "user.name", "NVD-Tracker"], cwd=cwd)
    _run(["config", "user.email", "nvd-tracker@local"], cwd=cwd)


def commit_all(message: str, cwd: str = ".") -> str:
    """Stage all tracked files and the tables, then commit. Return the hash."""
    _run(["add", "-A"], cwd=cwd)
    # An empty diff produces no commit; that is fine, we just return the head.
    result = subprocess.run(
        ["git", "diff", "--cached", "--quiet"], cwd=cwd, capture_output=True
    )
    if result.returncode == 0:
        out = _run(["rev-parse", "HEAD"], cwd=cwd)
        return out.strip()
    _run(["commit", "-m", message], cwd=cwd)
    out = _run(["rev-parse", "HEAD"], cwd=cwd)
    return out.strip()


def show_table_at_hash(hash_: str, table: str = "output/table.current", cwd: str = ".") -> str:
    """Read a table file from a past commit. Return the raw text."""
    return _run(["show", f"{hash_}:{table}"], cwd=cwd)

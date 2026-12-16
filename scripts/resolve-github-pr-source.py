# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Resolve a PR merge to the immutable source GitHub verified for its parents."""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from email.message import Message
from typing import Optional
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.strip()


def rate_limit_wait(headers: Message) -> Optional[float]:
    """Seconds until GitHub accepts requests again, if this is a rate limit."""
    retry_after = headers.get("retry-after")
    if retry_after is not None and retry_after.isdigit():
        return float(retry_after)
    if headers.get("x-ratelimit-remaining") == "0":
        reset = headers.get("x-ratelimit-reset")
        if reset is not None and reset.isdigit():
            return max(0.0, int(reset) - time.time())
    return None


def resolve_source(
    merge: str,
    api: str,
    repository: str,
    timeout: int,
    interval: int,
    token: Optional[str] = None,
) -> str:
    parents = git("show", "-s", "--format=%P", merge).split()
    if len(parents) != 2:
        raise ValueError(f"Expected a two-parent PR merge commit, got {merge}")
    base, head = parents
    context = f"reproducibility/merge/{base}"
    url = f"{api}/repos/{repository}/commits/{head}/status?per_page=100"
    deadline = time.monotonic() + timeout
    print(
        f"Waiting for GitHub's verified merge of {head} into {base}.", file=sys.stderr
    )

    etag = None
    payload = None
    while True:
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        # GitHub does not count 304 Not Modified against the rate limit.
        if etag is not None:
            headers["If-None-Match"] = etag
        try:
            with urlopen(Request(url, headers=headers), timeout=60) as response:
                payload = json.load(response)
                etag = response.headers.get("etag")
        except HTTPError as error:
            if error.code == 304 and payload is not None:
                pass
            else:
                wait = (
                    rate_limit_wait(error.headers) if error.code in (403, 429) else None
                )
                if wait is None:
                    raise
                wait = max(wait, 1.0)
                remaining = deadline - time.monotonic()
                if wait > remaining:
                    raise ValueError(
                        f"GitHub API rate limit exceeded; it resets in {wait:.0f}s, "
                        f"after the {timeout}s status timeout. Set GITHUB_TOKEN "
                        "to raise the limit; no source was selected."
                    ) from error
                print(
                    f"GitHub API rate limit exceeded, retrying in {wait:.0f}s.",
                    file=sys.stderr,
                )
                time.sleep(wait)
                continue
        if not isinstance(payload, dict) or not isinstance(
            payload.get("statuses"), list
        ):
            raise ValueError("GitHub returned an invalid commit status response")
        for entry in payload["statuses"]:
            if not isinstance(entry, dict):
                raise ValueError("GitHub returned an invalid commit status entry")
            if entry.get("context") != context:
                continue
            if entry.get("state") != "success":
                raise ValueError(f"GitHub has not verified this merge: {entry}")
            description = entry.get("description")
            match = (
                re.fullmatch(r"M:([0-9a-f]{40})", description)
                if isinstance(description, str)
                else None
            )
            if match is None:
                raise ValueError(f"Invalid verified merge record: {entry}")
            selected = match.group(1)
            exists = subprocess.run(
                ["git", "cat-file", "-e", f"{selected}^{{commit}}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if exists.returncode != 0:
                git("fetch", "--no-tags", "origin", selected)
            if git("show", "-s", "--format=%P", selected).split() != parents:
                raise ValueError("GitHub's verified merge has different PR parents")
            if git("rev-parse", f"{selected}^{{tree}}") != git(
                "rev-parse", f"{merge}^{{tree}}"
            ):
                raise ValueError("GitHub's verified merge has a different source tree")
            print(f"Using GitHub's verified merge {selected}.", file=sys.stderr)
            return selected

        if time.monotonic() >= deadline:
            raise ValueError(
                f"No verified merge record for head {head} and base {base} within "
                f"{timeout}s. Check the Docker reproducibility workflow; no source "
                "was selected."
            )
        time.sleep(interval)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("merge", help="The checked-out PR merge commit")
    args = parser.parse_args()
    if re.fullmatch(r"[0-9a-f]{40}", args.merge) is None:
        parser.error("merge must be a full commit hash")
    try:
        timeout = int(os.environ.get("SCITT_STATUS_TIMEOUT", "1200"))
        interval = int(os.environ.get("SCITT_STATUS_INTERVAL", "30"))
        if timeout < 0 or interval < 0:
            raise ValueError("Status timeout and interval must be non-negative")
        print(
            resolve_source(
                args.merge,
                os.environ.get("SCITT_STATUS_API", "https://api.github.com"),
                os.environ.get("SCITT_STATUS_REPO", "microsoft/scitt-ccf-ledger"),
                timeout,
                interval,
                os.environ.get("GITHUB_TOKEN") or None,
            )
        )
    except (ValueError, URLError, TimeoutError, subprocess.CalledProcessError) as error:
        sys.exit(f"Could not select GitHub's verified PR source: {error}")


if __name__ == "__main__":
    main()

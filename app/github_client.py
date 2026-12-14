import os
import time

import jwt
import requests
from dotenv import load_dotenv

load_dotenv()

APP_ID = os.getenv("APP_ID")
PRIVATE_KEY_PATH = os.getenv("PRIVATE_KEY_PATH", "private-key.pem")
API = "https://api.github.com"


def make_app_jwt() -> str:
    """Step 1: sign a short-lived ID card with our private key."""
    with open(PRIVATE_KEY_PATH) as f:
        private_key = f.read()
    now = int(time.time())
    payload = {
        "iat": now - 60,   # issued 60 seconds ago (allows for clock drift)
        "exp": now + 540,  # expires in 9 minutes
        "iss": APP_ID,     # who we are
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


def get_installation_token(installation_id: int) -> str:
    """Step 2: trade the ID card for a key that works on the installed repo."""
    response = requests.post(
        f"{API}/app/installations/{installation_id}/access_tokens",
        headers={
            "Authorization": f"Bearer {make_app_jwt()}",
            "Accept": "application/vnd.github+json",
        },
        timeout=10,
    )
    response.raise_for_status()  # throws an error if GitHub says no
    return response.json()["token"]


def post_comment(installation_id: int, repo: str, pr_number: int, text: str) -> None:
    """Post a comment on a pull request."""
    token = get_installation_token(installation_id)
    response = requests.post(
        f"{API}/repos/{repo}/issues/{pr_number}/comments",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        },
        json={"body": text},
        timeout=10,
    )
    response.raise_for_status()


def get_pr_files(installation_id: int, repo: str, pr_number: int) -> list[dict]:
    """Get the list of files changed in a PR, including each file's diff."""
    token = get_installation_token(installation_id)
    response = requests.get(
        f"{API}/repos/{repo}/pulls/{pr_number}/files",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        },
        params={"per_page": 100},
        timeout=10,
    )
    response.raise_for_status()
    return response.json()

def create_check_run(
    installation_id: int,
    repo: str,
    head_sha: str,
    conclusion: str,
    title: str,
    summary: str,
) -> None:
    """Report a finished check (success, neutral, or failure) on a commit."""
    token = get_installation_token(installation_id)
    response = requests.post(
        f"{API}/repos/{repo}/check-runs",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        },
        json={
            "name": "PR Guard",
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": conclusion,
            "output": {"title": title, "summary": summary},
        },
        timeout=10,
    )
    response.raise_for_status()
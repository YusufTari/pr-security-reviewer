import hashlib
import hmac
import os

from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request

from app.github_client import get_pr_files, post_comment
from app.scanner import build_report, scan_patch

load_dotenv()

WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "")

app = FastAPI(title="PR Security Reviewer")


def verify_signature(body: bytes, signature_header: str | None) -> bool:
    """Return True only if the message was signed with our secret."""
    if not signature_header or not WEBHOOK_SECRET:
        return False
    digest = hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    expected = "sha256=" + digest
    return hmac.compare_digest(expected, signature_header)


def review_pull_request(installation_id: int, repo: str, pr_number: int) -> None:
    """Scan the PR's added lines and comment with the results."""
    print(f"Reviewing PR #{pr_number} in {repo}")
    findings = []
    for changed_file in get_pr_files(installation_id, repo, pr_number):
        patch = changed_file.get("patch")  # missing for binary or huge files
        if patch:
            findings.extend(scan_patch(changed_file["filename"], patch))
    print(f"Found {len(findings)} possible secret(s)")
    post_comment(installation_id, repo, pr_number, build_report(findings))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/webhook")
async def webhook(request: Request, background_tasks: BackgroundTasks):
    body = await request.body()
    if not verify_signature(body, request.headers.get("X-Hub-Signature-256")):
        raise HTTPException(status_code=401, detail="Invalid signature")

    event = request.headers.get("X-GitHub-Event")
    payload = await request.json()
    action = payload.get("action")
    print(f"Verified event: {event}, action: {action}")

    # Only react when a PR is opened, reopened, or gets new commits
    if event == "pull_request" and action in ("opened", "reopened", "synchronize"):
        background_tasks.add_task(
            review_pull_request,
            payload["installation"]["id"],
            payload["repository"]["full_name"],
            payload["pull_request"]["number"],
        )

    return {"received": True}
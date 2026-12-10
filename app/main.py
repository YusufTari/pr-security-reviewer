from fastapi import FastAPI, Request

app = FastAPI(title = "PR Security Reviewer")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/webhook")
async def webhook(request: Request):
    event = request.headers.get("X-GitHub-Event")
    payload = await request.json()
    print(f"Received event: {event}, action: {payload.get('action')}")
    return {"received": True}
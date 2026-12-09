.PHONY: install test run tunnel

install:
	uv sync

test:
	uv run pytest -q

# The hub on :8010. The judge uses ACE_LLM (local by default: a server on :8080).
run:
	uv run uvicorn ace_hub.relay:app --host 127.0.0.1 --port 8010 --proxy-headers --forwarded-allow-ips='*'

# A public https address for the hub (cloud agents cannot reach localhost).
tunnel:
	cloudflared tunnel --no-autoupdate --url http://127.0.0.1:8010

gemini:  # the Gemini agent (separate program): make gemini LINK=https://…/l/TOKEN
	uv run python -m ace_hub.gemini_agent --link "$(LINK)"

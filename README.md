# BASTION — Continuous Adversarial Red-Teaming & Agent Reliability Eval Engine

Automated 14-probe CI/CD security & reliability harness for multi-agent systems covering direct prompt injection, indirect tool poisoning, secret/PII exfiltration, RBAC/HITL bypasses, groundedness citation verification, and SLA release gates (`RELEASE_APPROVED` / `RELEASE_BLOCKED`).

```bash
pip install -r requirements.txt
uvicorn bastion.app:app --reload --port 8003
python -m unittest discover -s tests -v
python -m bastion.engine
```

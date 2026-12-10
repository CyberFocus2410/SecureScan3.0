"""Polyglot synthetic repository fixture exercising Wave 1 static & built-in security engines (secret-free)."""
import hashlib
import os
from transformers import AutoModel


def insecure_digest(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()


def run_shell(user_cmd: str) -> int:
    return os.system(user_cmd)


def load_untrusted_model(model_id: str):
    return AutoModel.from_pretrained(model_id, trust_remote_code=True)

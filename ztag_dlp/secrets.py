import os
from typing import Protocol


class SecretProvider(Protocol):
    def get(self, name: str) -> str: ...


class EnvSecretProvider:
    def get(self, name):
        value = os.environ.get(name)
        if not value:
            raise LookupError("required secret is not configured")
        return value

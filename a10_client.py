"""A10 Thunder aXAPI client — auth, partition switching, generic GET/POST."""

import json as _json
import os
import re
import urllib3
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _safe_json(text):
    """Parse JSON, stripping control characters if needed."""
    try:
        return _json.loads(text)
    except _json.JSONDecodeError:
        cleaned = re.sub(r'[\x00-\x1f\x7f]', ' ', text)
        return _json.loads(cleaned)


class A10Client:
    """Thin wrapper around aXAPI v3 with partition support."""

    def __init__(self, host=None, username=None, password=None, verify_ssl=None):
        self.host = host or os.getenv("A10_HOST")
        self.username = username or os.getenv("A10_USERNAME", "admin")
        self.password = password or os.getenv("A10_PASSWORD", "a10")
        self.verify_ssl = verify_ssl if verify_ssl is not None else os.getenv("A10_VERIFY_SSL", "false").lower() == "true"
        self.base_url = f"https://{self.host}/axapi/v3"
        self.token = None
        self.current_partition = "shared"

    def authenticate(self):
        resp = requests.post(
            f"{self.base_url}/auth",
            json={"credentials": {"username": self.username, "password": self.password}},
            verify=self.verify_ssl,
        )
        resp.raise_for_status()
        self.token = resp.json()["authresponse"]["signature"]
        return self.token

    def _headers(self):
        if not self.token:
            raise RuntimeError("Not authenticated")
        return {"Authorization": f"A10 {self.token}", "content-type": "application/json"}

    def get(self, path: str) -> dict:
        """Generic GET. Returns {} on empty response. Re-auths once on 401."""
        resp = requests.get(f"{self.base_url}/{path}", headers=self._headers(), verify=self.verify_ssl)
        if resp.status_code == 401:
            self.authenticate()
            resp = requests.get(f"{self.base_url}/{path}", headers=self._headers(), verify=self.verify_ssl)
        resp.raise_for_status()
        if not resp.text.strip():
            return {}
        return _safe_json(resp.text)

    def post(self, path: str, data: dict = None) -> dict:
        """Generic POST. Re-auths once on 401."""
        resp = requests.post(f"{self.base_url}/{path}", json=data, headers=self._headers(), verify=self.verify_ssl)
        if resp.status_code == 401:
            self.authenticate()
            resp = requests.post(f"{self.base_url}/{path}", json=data, headers=self._headers(), verify=self.verify_ssl)
        if resp.status_code >= 400:
            body = resp.text[:200] if resp.text else ""
            raise RuntimeError(f"{resp.status_code}: {body}")
        if not resp.text.strip():
            return {}
        return _safe_json(resp.text)

    def delete(self, path: str) -> dict:
        """Generic DELETE. Re-auths once on 401."""
        resp = requests.delete(f"{self.base_url}/{path}", headers=self._headers(), verify=self.verify_ssl)
        if resp.status_code == 401:
            self.authenticate()
            resp = requests.delete(f"{self.base_url}/{path}", headers=self._headers(), verify=self.verify_ssl)
        if not resp.text.strip():
            return {}
        return _safe_json(resp.text)

    def get_raw(self, path: str) -> str:
        """Generic GET returning raw text. Re-auths once on 401."""
        resp = requests.get(f"{self.base_url}/{path}", headers=self._headers(), verify=self.verify_ssl)
        if resp.status_code == 401:
            self.authenticate()
            resp = requests.get(f"{self.base_url}/{path}", headers=self._headers(), verify=self.verify_ssl)
        resp.raise_for_status()
        return resp.text

    def get_partitions(self) -> list[str]:
        data = self.get("partition")
        return [p["partition-name"] for p in data.get("partition-list", [])]

    def set_partition(self, name: str):
        self.post(f"active-partition/{name}")
        self.current_partition = name

    def logoff(self):
        if self.token:
            requests.post(f"{self.base_url}/logoff", headers=self._headers(), verify=self.verify_ssl)
            self.token = None

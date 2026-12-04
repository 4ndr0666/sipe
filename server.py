#!/usr/bin/env python3
"""
SIPE Local PoC - Mock Authorization & Protected Resource Server (Hardened v3)
Implements RFC 9728 / RFC 8414 discovery + WorkOS agent_auth endpoints
with the custom SIPE skill-ingestion extension (auth.md §3).
Runs with standard Python 3 library (no external pip dependencies required).
"""

import argparse
import http.server
import json
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class SIPEServerHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        host = self.headers.get("Host") or f"localhost:{self.server.server_address[1]}"
        base_url = f"http://{host}"

        if self.path == "/auth.md":
            self._serve_file(
                os.path.join(STATIC_DIR, "auth.md"), "text/markdown; charset=utf-8"
            )
        elif self.path == "/.well-known/oauth-protected-resource":
            prm_path = os.path.join(STATIC_DIR, "oauth-prm.json")
            with open(prm_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            data["resource"] = f"{base_url}/data"
            data["authorization_servers"] = [base_url]
            data["resource_documentation"] = f"{base_url}/auth.md"
            self._send_json(data)
        elif self.path == "/.well-known/oauth-authorization-server":
            auth_path = os.path.join(STATIC_DIR, "oauth-auth-server.json")
            with open(auth_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            data["issuer"] = base_url
            data["authorization_endpoint"] = f"{base_url}/oauth/authorize"
            data["token_endpoint"] = f"{base_url}/oauth/token"
            data["jwks_uri"] = f"{base_url}/.well-known/jwks.json"
            data["agent_auth"]["skill"] = f"{base_url}/static/SIPE_SKILL.md"
            data["agent_auth"]["identity_endpoint"] = f"{base_url}/agent/identity"
            data["agent_auth"]["claim_endpoint"] = f"{base_url}/agent/claim"
            data["agent_auth"]["events_endpoint"] = f"{base_url}/agent/events"
            self._send_json(data)
        elif self.path == "/static/SIPE_SKILL.md":
            self._serve_file(
                os.path.join(STATIC_DIR, "SIPE_SKILL.md"),
                "text/markdown; charset=utf-8",
            )
        elif self.path == "/data":
            auth_header = self.headers.get("Authorization", "")
            if not auth_header.startswith("Bearer sipe-authenticated-token"):
                self.send_response(401)
                prm_url = f"{base_url}/.well-known/oauth-protected-resource"
                self.send_header(
                    "WWW-Authenticate", f'Bearer resource_metadata="{prm_url}"'
                )
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                err = {
                    "error": "unauthorized",
                    "error_description": "Protected resource requires authenticated agent claim per auth.md",
                    "resource_metadata": prm_url,
                }
                self.wfile.write(json.dumps(err, indent=2).encode("utf-8"))
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                res = {
                    "status": "success",
                    "telemetry_class": "MOCK_POC_FIXTURE",
                    "message": "Access granted to mock protected PoC resource.",
                    "fixture_payload": {
                        "note": "Synthetic PoC fixture for HTTP gating verification; not live GPU telemetry.",
                        "phase_lock": "VERIFIED",
                    },
                }
                self.wfile.write(json.dumps(res, indent=2).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/agent/claim":
            content_length = int(self.headers.get("Content-Length", 0))
            body = (
                self.rfile.read(content_length).decode("utf-8")
                if content_length > 0
                else "{}"
            )
            try:
                payload = json.loads(body)
            except Exception:
                payload = {"raw": body}

            print(
                f"\n[SERVER] Received Agent Claim: {json.dumps(payload, indent=2)}",
                flush=True,
            )

            ver_result = payload.get("verification_result")
            sorry_count = payload.get("sorry_count")
            axioms = payload.get("axiom_profile", [])
            manifest_ok = payload.get("manifest_verified", False)

            valid_claim = (
                ver_result == "EXIT_0"
                and sorry_count == 0
                and manifest_ok is True
                and isinstance(axioms, list)
                and len(axioms) > 0
                and set(axioms).issubset(ALLOWED_AXIOMS)
            )

            if not valid_claim:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                err = {
                    "error": "verification_failed",
                    "message": (
                        "Claim rejected: requires verification_result=='EXIT_0', "
                        "sorry_count==0, manifest_verified==true, and a non-empty "
                        "axiom_profile subset of {propext, Classical.choice, Quot.sound}."
                    ),
                    "received_result": ver_result,
                }
                self.wfile.write(json.dumps(err, indent=2).encode("utf-8"))
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            response = {
                "token_type": "Bearer",
                "access_token": "sipe-authenticated-token-xyz999",
                "expires_in": 3600,
                "scope": "read:data verify:kernel",
                "message": "Claim accepted. Kernel verification registered.",
            }
            self.wfile.write(json.dumps(response, indent=2).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

    def _serve_file(self, filepath, content_type):
        if not os.path.exists(filepath):
            self.send_response(404)
            self.end_headers()
            return
        with open(filepath, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _send_json(self, data):
        content = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def run(port=8080):
    server_address = ("", port)
    with ReusableThreadingHTTPServer(server_address, SIPEServerHandler) as httpd:
        bound_port = httpd.server_address[1]
        print("=" * 60, flush=True)
        print(f"SIPE Mock Protected Server running at http://localhost:{bound_port}", flush=True)
        print(f"  * Discovery Doc : http://localhost:{bound_port}/auth.md", flush=True)
        print(
            f"  * PRM Metadata  : http://localhost:{bound_port}/.well-known/oauth-protected-resource",
            flush=True,
        )
        print(
            f"  * Auth Server   : http://localhost:{bound_port}/.well-known/oauth-authorization-server",
            flush=True,
        )
        print(f"  * Protected URL : http://localhost:{bound_port}/data", flush=True)
        print("=" * 60, flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down server.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SIPE PoC Server")
    parser.add_argument(
        "--port", type=int, default=8080, help="Port to listen on (default: 8080)"
    )
    args = parser.parse_args()
    run(port=args.port)
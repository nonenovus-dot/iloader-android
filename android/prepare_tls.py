#!/usr/bin/env python3
"""Prepare a checksum-pinned Android-only reqwest patch.

No insecure certificate fallback. Keep hostname, chain, expiry, TLS signature
checks and any explicitly supplied roots (including Apple's root). Android
uses Mozilla WebPKI roots without JVM callbacks; desktop stays unchanged.
The generated patch/config/lock changes are local build inputs, not downloads
at app runtime. Use --restore to restore the checkout before desktop work.
"""
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.13.5"
CHECKSUM = "16a1cfa75cc186dd73d5818e510e042e40927bccc9c236b061cea97e1eb08029"
BASE = ROOT / "android" / ".tls"
VENDOR = BASE / ("reqwest-" + VERSION)
CONFIG = ROOT / ".cargo" / "config.toml"
LOCK = ROOT / "Cargo.lock"
PATCH_CONFIG = "[patch.crates-io]\nreqwest = { path = " + json.dumps(str(VENDOR)) + " }\n"
SOURCE_LINES = f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{CHECKSUM}"\n'
BLOCK_PATTERN = re.compile(r'(\[\[package\]\]\nname = "reqwest"\nversion = "0\.13\.5"\n)(.*?)(?=\n\[\[package\]\]|\Z)', re.S)
ROOT_DEP = ' "webpki-roots 1.0.9",\n'
BEGIN = '                        let verifier = if config.root_certs.is_empty() {\n'
END = '                            .with_custom_certificate_verifier(Arc::new(verifier))\n'
ANDROID = '''                        #[cfg(target_os = "android")]
                        {
                            // No Android JNI certificate-verification callbacks.
                            // The standard rustls/WebPKI verifier checks chain,
                            // expiration, hostname, signatures and constraints.
                            let mut roots = crate::tls::rustls_store(config.root_certs)?;
                            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                            config_builder.with_root_certificates(roots)
                        }
                        #[cfg(not(target_os = "android"))]
                        {
'''
def rewrite_lock(restore=False):
    data = LOCK.read_text()
    m = BLOCK_PATTERN.search(data)
    if not m:
        raise RuntimeError("Pinned reqwest 0.13.5 missing from Cargo.lock")
    body = m.group(2)
    if restore:
        if SOURCE_LINES not in body:
            body = SOURCE_LINES + body.replace(ROOT_DEP, "")
    else:
        if SOURCE_LINES in body:
            body = body.replace(SOURCE_LINES, "")
            if ' "web-sys",\n' not in body:
                raise RuntimeError("Unexpected reqwest lock format")
            body = body.replace(' "web-sys",\n', ' "web-sys",\n' + ROOT_DEP)
        if ROOT_DEP not in body:
            raise RuntimeError("Missing WebPKI root dependency")
    updated = data[:m.start()] + m.group(1) + body + data[m.end():]
    if updated != data:
        LOCK.write_text(updated)

def prepare():
    if CONFIG.exists() and CONFIG.read_text() != PATCH_CONFIG:
        raise RuntimeError("Existing Cargo config not owned by TLS preparation; refusing to overwrite")
    if not VENDOR.is_dir():
        BASE.mkdir(parents=True, exist_ok=True)
        url = f"https://static.crates.io/crates/reqwest/reqwest-{VERSION}.crate"
        with urllib.request.urlopen(url, timeout=60) as response:
            archive = response.read()
        if hashlib.sha256(archive).hexdigest() != CHECKSUM:
            raise RuntimeError("reqwest crate checksum mismatch")
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            tar.extractall(BASE, filter="data")
    source = VENDOR / "src" / "async_impl" / "client.rs"
    data = source.read_text()
    if ANDROID not in data:
        if data.count(BEGIN) != 1 or data.count(END) != 1:
            raise RuntimeError("Unexpected reqwest verifier code; refusing blind patch")
        start = data.index(BEGIN)
        stop = data.index(END, start) + len(END)
        original = data[start:stop]
        data = data[:start] + ANDROID + original + "                        }\n" + data[stop:]
        source.write_text(data)
    manifest = VENDOR / "Cargo.toml"
    content = manifest.read_text()
    dependency = "\n[target.'cfg(target_os = \"android\")'.dependencies.webpki-roots]\nversion = \"=1.0.9\"\n"
    if dependency not in content:
        manifest.write_text(content + dependency)
    rewrite_lock()
    CONFIG.parent.mkdir(exist_ok=True)
    CONFIG.write_text(PATCH_CONFIG)
    print("Android TLS: pinned reqwest 0.13.5 + Mozilla WebPKI roots 1.0.9; hostname and chain verification enabled")

if __name__ == "__main__":
    if "--restore" in sys.argv:
        if CONFIG.exists() and CONFIG.read_text() != PATCH_CONFIG:
            raise RuntimeError("Unexpected Cargo config; refusing to overwrite")
        rewrite_lock(restore=True)
        if CONFIG.exists():
            CONFIG.unlink()
    else:
        prepare()

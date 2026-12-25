import fsspec
import logging
import os
import re
import requests
import shutil
import subprocess
import tempfile
from django.core.management.base import BaseCommand
from django.conf import settings
from pathlib import Path
from urllib.parse import urlparse


class Command(BaseCommand):
    help = "Downloads a new app version"

    def add_arguments(self, parser):
        parser.add_argument("version", type=str)

    def handle(self, *args, **options):
        version = options["version"]
        target = f"{settings.APP_DIST_STORAGE}/{version}"

        fs = fsspec.filesystem(urlparse(settings.APP_DIST_STORAGE).scheme)

        plugin_list = [
            "tabby-web-container",
            "tabby-core",
            "tabby-settings",
            "tabby-terminal",
            "tabby-ssh",
            "tabby-community-color-schemes",
            "tabby-serial",
            "tabby-telnet",
            "tabby-web",
            "tabby-web-demo",
        ]

        with tempfile.TemporaryDirectory() as tempdir:
            tempdir = Path(tempdir)
            for plugin in plugin_list:
                logging.info(f"Resolving {plugin}@{version}")
                response = requests.get(f"{settings.NPM_REGISTRY}/{plugin}/{version}")
                response.raise_for_status()
                info = response.json()
                url = info["dist"]["tarball"]

                logging.info(f"Downloading {plugin}@{version} from {url}")
                response = requests.get(url)

                with tempfile.NamedTemporaryFile("wb") as f:
                    f.write(response.content)
                    f.flush()
                    plugin_final_target = Path(tempdir) / plugin

                    with tempfile.TemporaryDirectory() as extraction_tmp:
                        subprocess.check_call(
                            ["tar", "-xzf", f.name, "-C", str(extraction_tmp)]
                        )
                        shutil.move(
                            Path(extraction_tmp) / "package", plugin_final_target
                        )

            # browserify-sign treats bare SHA-2 names as ECDSA.
            bundle = os.path.join(tempdir, "tabby-ssh", "dist", "index.js")
            with open(bundle, "rb") as f:
                source = f.read()
            patched = re.sub(
                rb"(\.includes\('rsa-sha2-(256|512)'\)\)\s*\{\s*signatureAlgo = ')sha\2'",
                rb"\1RSA-SHA\2'",
                source,
            )
            # RFC 8308: prefer server-sig-algs over ssh2's host key heuristic for RSA authentication.
            if b"_remoteHostKeyAlgorithms" in patched and b"server-sig-algs" not in patched:
                patched = patched.replace(b"SUPPORTED_KEX);", b"SUPPORTED_KEX).concat('ext-info-c');")
                patched = re.sub(
                    rb"(this(?:\._protocol)?)\._remoteHostKeyAlgorithms",
                    rb"(\1._serverSigAlgs || \g<0>)",
                    patched,
                )
                patched = patched.replace(
                    b"[MESSAGE.SERVICE_ACCEPT]:",
                    b"""7: (self, payload) => { // SSH_MSG_EXT_INFO
    bufferParser.init(payload, 1);
    for (let n = bufferParser.readUInt32BE(); n > 0; --n) {
      if (bufferParser.readString(true) === 'server-sig-algs') {
        self._serverSigAlgs = bufferParser.readList();
        break;
      }
      if (bufferParser.skipString() === undefined) break;
    }
    bufferParser.clear();
  },
  [MESSAGE.SERVICE_ACCEPT]:""",
                )
            # Only intercept SSH connection setup, leaving profile settings intact.
            patched = re.sub(
                rb"(?m)^([ \t]*)if \((this\.profile\.options\.(?:socks|http)ProxyHost)\) \{(?=\s*this\.emitServiceMessage)",
                rb"\1if (\2 && window.__connector__?.shouldIgnoreProxy?.(\2)) {"
                rb" this.emitServiceMessage('Ignoring local proxy ' + \2); } else if (\2) {",
                patched,
            )
            if patched != source:
                with open(bundle, "wb") as f:
                    f.write(patched)

            if fs.exists(target):
                fs.rm(target, recursive=True)
            # fs.mkdir(target)
            fs.put(str(tempdir), target, recursive=True)

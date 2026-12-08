#!/usr/bin/env python3
"""Build a release manifest and sign its checksums with the dedicated KMS key."""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

REPOSITORY = "worldcoin/backup-service"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?"
ALGORITHM = "ML_DSA_SHAKE_256"
MANIFEST = "release-manifest.json"
CHECKSUMS = "release-checksums.sha512"
SIGNATURE = CHECKSUMS + ".mldsa65.sig"


def command(*args, timeout=60):
    return subprocess.check_output(args, timeout=timeout)


def release_record(tag):
    release = json.loads(command("gh", "api", f"repos/{REPOSITORY}/releases/tags/{tag}"))
    if release["tag_name"] != tag or release["draft"]:
        raise ValueError(f"{tag} is not a published GitHub release")
    return release


def image_subject(image, version, commit, workflow):
    digest = command("oras", "resolve", f"{image}:{version}").decode().strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("OCI registry returned an invalid image digest")
    reference = f"{image}@{digest}"
    command(
        "gh", "attestation", "verify", f"oci://{reference}",
        "--repo", REPOSITORY, "--signer-workflow", f"{REPOSITORY}/.github/workflows/{workflow}",
        "--source-digest", commit, "--format", "json",
        timeout=120,
    )
    return {"type": "oci-image", "reference": reference}


def valid_tag(tag):
    return re.fullmatch(VERSION, tag) is not None


def release_subjects(tag, commit):
    release = release_record(tag)
    if release["prerelease"]:
        # The existing publication workflow intentionally skips images for prereleases.
        source = command("git", "archive", "--format=tar", "--prefix=backup-service/", commit)
        return [{"type": "git-archive", "sha256": hashlib.sha256(source).hexdigest()}]
    return [image_subject(f"ghcr.io/{REPOSITORY}", tag, commit, "release-docker.yml")]


def prepare(tag, approved_commit, output):
    if len(tag) > 128 or not valid_tag(tag):
        raise ValueError("Unsupported release tag")
    if not re.fullmatch(r"[0-9a-f]{40}", approved_commit):
        raise ValueError("Expected the signing workflow's main commit")
    ref = f"refs/tags/{tag}"
    # Resolve the current remote tag, even if a mutable tag moved after checkout.
    command("git", "fetch", "--no-tags", "origin", f"+{ref}:{ref}", timeout=120)
    source = command("git", "rev-parse", "--verify", f"{ref}^{{commit}}").decode().strip()
    command("git", "merge-base", "--is-ancestor", source, approved_commit)
    manifest = {
        "schema": 1,
        "repository": REPOSITORY,
        "tag": tag,
        "source_commit": source,
        "subjects": release_subjects(tag, source),
    }
    output.mkdir()
    contents = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    (output / MANIFEST).write_bytes(contents)
    (output / CHECKSUMS).write_text(f"{hashlib.sha512(contents).hexdigest()}  {MANIFEST}\n")


def sign(output, expected_manifest_sha256, key_arn, expected_fingerprint):
    manifest = (output / MANIFEST).read_bytes()
    if hashlib.sha256(manifest).hexdigest() != expected_manifest_sha256:
        raise ValueError("Release manifest does not match the digest shown for approval")
    checksums = output / CHECKSUMS
    digest = hashlib.sha512(manifest).hexdigest()
    if checksums.read_bytes() != f"{digest}  {MANIFEST}\n".encode("ascii"):
        raise ValueError("Release manifest checksums do not match")

    key = re.fullmatch(r"arn:aws:kms:([a-z0-9-]+):[0-9]{12}:key/[0-9a-f-]{36}", key_arn)
    if not key or not re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint):
        raise ValueError("An immutable AWS KMS key ARN and SHA-256 public-key fingerprint are required")
    kms = (
        "aws", "kms", "--region", key[1], "--output", "json", "--no-cli-pager",
        "--cli-connect-timeout", "5", "--cli-read-timeout", "15",
    )
    public = json.loads(command(*kms, "get-public-key", "--key-id", key_arn))
    spki = base64.b64decode(public["PublicKey"], validate=True)
    if (
        public["KeyId"] != key_arn or public["KeySpec"] != "ML_DSA_65"
        or public["KeyUsage"] != "SIGN_VERIFY" or public["SigningAlgorithms"] != [ALGORITHM]
        or hashlib.sha256(spki).hexdigest() != expected_fingerprint
    ):
        raise ValueError("KMS returned an unexpected key, usage, algorithm or public-key fingerprint")

    args = (
        "--key-id", key_arn, "--signing-algorithm", ALGORITHM, "--message-type", "RAW",
        "--message", f"fileb://{checksums}",
    )
    result = json.loads(command(*kms, "sign", *args))
    signature = base64.b64decode(result["Signature"], validate=True)
    if result["KeyId"] != key_arn or result["SigningAlgorithm"] != ALGORITHM or len(signature) != 3309:
        raise ValueError("KMS returned an invalid ML-DSA-65 signature")
    signature_path = output / SIGNATURE
    signature_path.write_bytes(signature)
    verified = json.loads(command(*kms, "verify", *args, "--signature", f"fileb://{signature_path}"))
    if verified["KeyId"] != key_arn or verified["SigningAlgorithm"] != ALGORITHM or verified["SignatureValid"] is not True:
        raise ValueError("KMS could not verify the ML-DSA signature")
    (output / "release-mldsa65.der").write_bytes(spki)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "sign"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.operation == "prepare":
        prepare(os.environ["RELEASE_TAG"], os.environ["GITHUB_SHA"], args.directory)
    else:
        sign(
            args.directory,
            os.environ["RELEASE_MANIFEST_SHA256"],
            os.environ["RELEASE_PQC_KEY_ARN"],
            os.environ["RELEASE_PQC_PUBLIC_KEY_SHA256"],
        )


if __name__ == "__main__":
    main()

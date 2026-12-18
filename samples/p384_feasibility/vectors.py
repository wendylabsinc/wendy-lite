"""Generate disposable public fixtures or verify a captured board run."""
import argparse
import datetime as dt
import hashlib
from pathlib import Path
import struct
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

TENANT = "spiffe://wendy.sh/tenant/00000000-0000-4000-8000-000000000001/"
DEVICE = (TENANT + "device/00000000-0000-4000-8000-000000000004").encode()
OPERATOR = (TENANT + "operator/00000000-0000-4000-8000-000000000002").encode()
BODY = b"\xa1\x61v\x01"  # small CBOR map
SUITES = [(ec.SECP256R1(), hashes.SHA256()), (ec.SECP384R1(), hashes.SHA384())]


def manifest(principal):
    return (b"wendy-local-mesh/manifest/4\0" + struct.pack(">I", len(principal))
            + principal + BODY)


def certificate(key, issuer, ca, digest):
    def name(cn):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])

    return (x509.CertificateBuilder()
            .subject_name(name("Demo CA" if ca else "Demo operator"))
            .issuer_name(name("Demo CA"))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc))
            .not_valid_after(dt.datetime(2035, 1, 1, tzinfo=dt.timezone.utc))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
            .sign(issuer, digest).public_bytes(Encoding.DER))


def generate(path):
    lines = []
    for curve, digest in SUITES:
        ca, operator, cloud = [ec.generate_private_key(curve) for _ in range(3)]
        width = curve.key_size // 8
        spki = operator.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        # Keep WLG3 bindings SHA-256. The wider test record has a distinct, demo-only magic.
        grant = ((b"WLG3" if width == 32 else b"DEMO") + b"\x01k"
                 + struct.pack(">QQ", 1700000000, 1700000060) + bytes(range(48))
                 + b"".join(hashlib.sha256(x).digest() for x in
                            (DEVICE, OPERATOR, spki, b"descriptor", b"attestation")))
        rs = utils.decode_dss_signature(cloud.sign(grant, ec.ECDSA(digest)))
        grant += b"".join(x.to_bytes(width, "big") for x in rs)
        items = dict(root=certificate(ca, ca, True, digest),
                     leaf=certificate(operator, ca, False, digest),
                     proof=operator.sign(manifest(OPERATOR), ec.ECDSA(digest)),
                     cloud=cloud.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint),
                     grant=grant)
        for key, value in items.items():
            data = ",".join(f"0x{x:02x}" for x in value)
            lines.append(f"static const uint8_t {key}{curve.key_size}[] = {{{data}}};")
    path.write_text("\n".join(lines) + "\n")


def verify(path):
    lines = path.read_text(errors="replace").splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == "ECC BEGIN"]
    if not starts:
        raise ValueError("no ECC BEGIN in log")
    start = starts[-1]
    lines = [line.strip() for line in lines[start:]]
    if "ECC PASS" not in lines or any("ECC FAIL" in line for line in lines):
        raise ValueError("missing or failed board checks")
    for curve, digest in SUITES:
        def get(label):
            prefix = f"DATA {curve.key_size} {label} "
            [value] = [line[len(prefix):] for line in lines if line.startswith(prefix)]
            return bytes.fromhex(value)

        csr = x509.load_der_x509_csr(get("csr"))
        key = csr.public_key()
        if (not csr.is_signature_valid or key.curve.name != curve.name
                or csr.signature_hash_algorithm.name != digest.name
                or csr.subject.rfc4514_string() != "CN=lite-demo"):
            raise ValueError("bad CSR")
        messages = dict(manifest=manifest(DEVICE),
                        service=b"wendy-mesh-service/record/1\0" + BODY,
                        inventory=b"wendy-mesh-service/inventory/1\0" + BODY,
                        tls=b" " * 64 + b"TLS 1.3, client CertificateVerify\0"
                        + hashlib.sha256(b"demo transcript").digest())
        for label, data in messages.items():
            key.verify(get(label), data, ec.ECDSA(digest))
        print(f"P-{curve.key_size} host PASS: CSR, {', '.join(messages)}")


def capture(port, path):
    import serial

    with serial.Serial(port, 115200, timeout=1) as uart, path.open("x") as log:
        deadline = time.monotonic() + 90
        started = False
        while time.monotonic() < deadline:
            line = uart.readline().decode(errors="replace").strip()
            if line == "ECC BEGIN":
                started = True
            if not started or not line:
                continue
            print(line, file=log, flush=True)
            if not line.startswith("DATA "):
                print(line, flush=True)
            if line == "ECC PASS" or line.startswith("ECC FAIL"):
                return
        raise TimeoutError("no complete run within 90 seconds")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("generate", "verify"))
    parser.add_argument("file", type=Path)
    parser.add_argument("--port", help="capture a fresh run into a new file before verifying")
    args = parser.parse_args()
    if args.port:
        if args.mode != "verify":
            parser.error("--port requires verify")
        capture(args.port, args.file)
    (generate if args.mode == "generate" else verify)(args.file)

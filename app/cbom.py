from __future__ import annotations

import json
import ssl
import socket
import struct
import os
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
from datetime import datetime, timezone
import uuid

KEX_OID_MAP = {
    "x25519": "1.3.101.110",
    "x448": "1.3.101.111",
    "p-256": "1.2.840.10045.3.1.7",
    "prime256v1": "1.2.840.10045.3.1.7",
    "secp256r1": "1.2.840.10045.3.1.7",
    "p-384": "1.3.132.0.34",
    "secp384r1": "1.3.132.0.34",
    "p-521": "1.3.132.0.35",
    "secp521r1": "1.3.132.0.35",
    "ecdhe": "1.2.840.10045.2.1",
    "dhe": "1.2.840.113549.1.3.1",
    "ffdhe2048": "1.2.840.113549.1.3.1",
    "rsa": "1.2.840.113549.1.1.1",
    "mlkem512": "2.16.840.1.101.3.4.4.1",
    "ml-kem-512": "2.16.840.1.101.3.4.4.1",
    "secp256r1mlkem512": "2.16.840.1.101.3.4.4.1",
    "x25519_mlkem512": "2.16.840.1.101.3.4.4.1",
    "mlkem768": "2.16.840.1.101.3.4.4.2",
    "ml-kem-768": "2.16.840.1.101.3.4.4.2",
    "x25519mlkem768": "2.16.840.1.101.3.4.4.2",
    "secp256r1mlkem768": "2.16.840.1.101.3.4.4.2",
    "p384_mlkem768": "2.16.840.1.101.3.4.4.2",
    "x448_mlkem768": "2.16.840.1.101.3.4.4.2",
    "mlkem1024": "2.16.840.1.101.3.4.4.3",
    "ml-kem-1024": "2.16.840.1.101.3.4.4.3",
    "secp384r1mlkem1024": "2.16.840.1.101.3.4.4.3",
    "p521_mlkem1024": "2.16.840.1.101.3.4.4.3",
}

ENC_OID_MAP = {
    ("AES-128", "GCM"): "2.16.840.1.101.3.4.1.6",
    ("AES-192", "GCM"): "2.16.840.1.101.3.4.1.26",
    ("AES-256", "GCM"): "2.16.840.1.101.3.4.1.46",
    ("AES-128", "CBC"): "2.16.840.1.101.3.4.1.2",
    ("AES-192", "CBC"): "2.16.840.1.101.3.4.1.22",
    ("AES-256", "CBC"): "2.16.840.1.101.3.4.1.42",
    ("AES-128", "CCM"): "2.16.840.1.101.3.4.1.7",
    ("AES-192", "CCM"): "2.16.840.1.101.3.4.1.27",
    ("AES-256", "CCM"): "2.16.840.1.101.3.4.1.47",
    ("ChaCha20", "Poly1305"): "1.2.840.113549.1.9.16.3.18",
    ("3DES", "CBC"): "1.2.840.113549.3.7",
}

SIG_OID_MAP = {
    "sha256withrsaencryption": "1.2.840.113549.1.1.11",
    "sha384withrsaencryption": "1.2.840.113549.1.1.12",
    "sha512withrsaencryption": "1.2.840.113549.1.1.13",
    "sha1withrsaencryption": "1.2.840.113549.1.1.5",
    "rsassapss": "1.2.840.113549.1.1.10",
    "ecdsa-with-sha256": "1.2.840.10045.4.3.2",
    "ecdsa-with-sha384": "1.2.840.10045.4.3.3",
    "ecdsa-with-sha512": "1.2.840.10045.4.3.4",
    "ecdsa-with-sha1": "1.2.840.10045.4.1",
    "ed25519": "1.3.101.112",
    "ed448": "1.3.101.113",
}


def _lookup_kex_oid(kex_name: str, is_pqc: bool) -> str | None:
    low = (kex_name or "").strip().lower()
    if low in KEX_OID_MAP:
        return KEX_OID_MAP[low]
    if is_pqc:
        if "1024" in low:
            return "2.16.840.1.101.3.4.4.3"
        if "512" in low:
            return "2.16.840.1.101.3.4.4.1"
        if "768" in low or "mlkem" in low or "kyber" in low:
            return "2.16.840.1.101.3.4.4.2"
    return None


def _kex_security_levels(kex_name: str, is_pqc: bool) -> tuple[int, int, str | None]:
    """Return (classicalSecurityLevel, nistQuantumSecurityLevel, parameterSetIdentifier) per NIST SP 800-57 & FIPS 203."""
    low = (kex_name or "").strip().lower()
    if is_pqc:
        if "1024" in low:
            return (256, 5, "1024")
        if "512" in low:
            return (128, 1, "512")
        return (192, 3, "768")
    if low in ("p-521", "secp521r1"):
        return (256, 0, "521")
    if low == "x448":
        return (224, 0, "448")
    if low in ("p-384", "secp384r1"):
        return (192, 0, "384")
    if low in ("x25519", "p-256", "prime256v1", "secp256r1", "ecdhe"):
        return (128, 0, "256")
    if "4096" in low or "3072" in low:
        return (128, 0, "3072" if "3072" in low else "4096")
    return (112, 0, "2048" if "2048" in low else None)


def _sig_security_levels(sig_alg: str) -> tuple[int, int]:
    """Return (classicalSecurityLevel, nistQuantumSecurityLevel) for a certificate signature algorithm."""
    low = (sig_alg or "").strip().lower()
    if "ml-dsa-87" in low or "mldsa87" in low:
        return (256, 5)
    if "ml-dsa-65" in low or "mldsa65" in low:
        return (192, 3)
    if "ml-dsa-44" in low or "mldsa44" in low:
        return (128, 2)
    if "sha1" in low or "md5" in low:
        return (80, 0)
    if "ed448" in low:
        return (224, 0)
    if "ed25519" in low:
        return (128, 0)
    if "ecdsa" in low:
        if "512" in low:
            return (256, 0)
        if "384" in low:
            return (192, 0)
        return (128, 0)
    if "rsa" in low:
        if "512" in low or "384" in low:
            return (128, 0)
        return (112, 0)
    return (112, 0)


def _pubkey_classical_security_level(algorithm: str, bits: int) -> int:
    """Return NIST SP 800-57 Part 1 Rev 5 classical security strength (bits) for asymmetric public keys."""
    alg = (algorithm or "").upper()
    if alg in ("RSA", "DSA"):
        if bits >= 15360:
            return 256
        if bits >= 7680:
            return 192
        if bits >= 3072:
            return 128
        if bits >= 2048:
            return 112
        return 80
    if alg == "ECDSA":
        if bits >= 512:
            return 256
        if bits >= 384:
            return 192
        if bits >= 256:
            return 128
        return 112
    if alg == "ED25519":
        return 128
    if alg == "ED448":
        return 224
    return 112


def _parse_encryption_spec(cipher_name: str) -> dict:
    """Parse symmetric encryption algorithm, mode, key size, ref, OID, and NIST security levels from a TLS cipher string."""
    c = (cipher_name or "").upper()
    if "CHACHA20" in c:
        enc_name, mode, key_bits = "ChaCha20", "Poly1305", "256"
        classical_lvl, quantum_lvl = 256, 5
    elif "3DES" in c or "DES-CBC3" in c:
        enc_name, mode, key_bits = "3DES", "CBC", "168"
        classical_lvl, quantum_lvl = 112, 0
    else:
        if "AES_256" in c or "AES256" in c:
            enc_name, key_bits = "AES-256", "256"
            classical_lvl, quantum_lvl = 256, 5
        elif "AES_192" in c or "AES192" in c:
            enc_name, key_bits = "AES-192", "192"
            classical_lvl, quantum_lvl = 192, 3
        elif "AES_128" in c or "AES128" in c:
            enc_name, key_bits = "AES-128", "128"
            classical_lvl, quantum_lvl = 128, 1
        else:
            enc_name, key_bits = "AES-128", "128"
            classical_lvl, quantum_lvl = 128, 1
        if "GCM" in c:
            mode = "GCM"
        elif "CCM" in c:
            mode = "CCM"
        elif "CBC" in c or c.endswith("-SHA") or c.endswith("-SHA256") or c.endswith("-SHA384"):
            mode = "CBC"
        else:
            mode = "GCM"
    ref_slug = f"{enc_name.lower()}-{mode.lower()}"
    return {
        "name": f"Encryption: {enc_name}-{mode}",
        "bom_ref": f"pkg:generic/crypto/encryption/{ref_slug}@latest",
        "primitive": "ae" if mode in ("GCM", "Poly1305", "CCM") else "block-cipher",
        "mode": mode.lower(),
        "key_bits": key_bits,
        "classical_level": classical_lvl,
        "quantum_level": quantum_lvl,
        "oid": ENC_OID_MAP.get((enc_name, mode)),
    }


def _extract_x509_cert_info(parsed_cert) -> dict:
    """Extract Level-2 CBOM metadata (subject, issuer, validity, signature OID, public key) from X.509 cert."""
    def _iso_utc(dt) -> str:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

    not_before_dt = getattr(parsed_cert, "not_valid_before_utc", None) or parsed_cert.not_valid_before
    not_after_dt = getattr(parsed_cert, "not_valid_after_utc", None) or parsed_cert.not_valid_after
    now_utc = datetime.now(timezone.utc)
    na_cmp = not_after_dt.replace(tzinfo=timezone.utc) if not_after_dt.tzinfo is None else not_after_dt.astimezone(timezone.utc)

    info = {
        "subjectName": parsed_cert.subject.rfc4514_string(),
        "issuerName": parsed_cert.issuer.rfc4514_string(),
        "notValidBefore": _iso_utc(not_before_dt),
        "notValidAfter": _iso_utc(not_after_dt),
        "expired": now_utc > na_cmp,
        "signatureAlgorithm": parsed_cert.signature_algorithm_oid._name,
        "signatureAlgorithmOid": parsed_cert.signature_algorithm_oid.dotted_string,
    }

    try:
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
        pub = parsed_cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            bits = int(pub.key_size)
            info["publicKey"] = {
                "algorithm": "RSA",
                "label": f"RSA-{bits}",
                "primitive": "pke",
                "size": bits,
                "parameterSetIdentifier": str(bits),
                "curve": None,
                "oid": "1.2.840.113549.1.1.1",
                "cryptoFunctions": ["encrypt", "verify"],
            }
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            bits = int(pub.key_size)
            raw_curve = getattr(pub.curve, "name", "") or f"P-{bits}"
            ec_curve_map = {
                "secp256r1": "secp256r1",
                "prime256v1": "secp256r1",
                "secp384r1": "secp384r1",
                "secp521r1": "secp521r1",
            }
            curve_name = ec_curve_map.get(raw_curve.lower(), raw_curve)
            info["publicKey"] = {
                "algorithm": "ECDSA",
                "label": f"ECDSA-{bits} ({curve_name})",
                "primitive": "signature",
                "size": bits,
                "parameterSetIdentifier": str(bits),
                "curve": curve_name,
                "oid": "1.2.840.10045.2.1",
                "cryptoFunctions": ["verify"],
            }
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            info["publicKey"] = {
                "algorithm": "Ed25519",
                "label": "Ed25519",
                "primitive": "signature",
                "size": 256,
                "parameterSetIdentifier": "256",
                "curve": "Ed25519",
                "oid": "1.3.101.112",
                "cryptoFunctions": ["verify"],
            }
        elif isinstance(pub, ed448.Ed448PublicKey):
            info["publicKey"] = {
                "algorithm": "Ed448",
                "label": "Ed448",
                "primitive": "signature",
                "size": 448,
                "parameterSetIdentifier": "448",
                "curve": "Ed448",
                "oid": "1.3.101.113",
                "cryptoFunctions": ["verify"],
            }
        elif isinstance(pub, dsa.DSAPublicKey):
            bits = int(pub.key_size)
            info["publicKey"] = {
                "algorithm": "DSA",
                "label": f"DSA-{bits}",
                "primitive": "signature",
                "size": bits,
                "parameterSetIdentifier": str(bits),
                "curve": None,
                "oid": "1.2.840.10040.4.1",
                "cryptoFunctions": ["verify"],
            }
    except Exception:
        pass

    return info


def build_cyclonedx_cbom(
    hostname: str,
    tls_version: str,
    cipher: str,
    cert_info: dict,
    pqc_info: dict,
    port: int = 443,
    tls_versions: dict | None = None,
) -> dict:
    """Generate a valid CycloneDX 1.6 CBOM with Cryptography extensions."""
    endpoint_display = f"[{hostname}]:{port}" if (":" in hostname and port != 443) else (f"{hostname}:{port}" if port != 443 else hostname)
    bom_ref_host = f"{hostname}-{port}" if port != 443 else hostname
    bom_ref_target = f"pkg:generic/endpoint/{bom_ref_host}@latest"
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CBOM Generator",
                        "version": "1.0.0"
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": f"HTTPS Endpoint: {endpoint_display}",
                "bom-ref": bom_ref_target
            }
        },
        "components": [],
        "dependencies": [
            {
                "ref": bom_ref_target,
                "dependsOn": []
            }
        ]
    }
    
    # Analyze the TLS cipher suite
    # Example format: TLS_AES_256_GCM_SHA384 or ECDHE-RSA-AES256-GCM-SHA384
    components = cbom["components"]
    dependencies = cbom["dependencies"][0]["dependsOn"]
    added_refs: set[str] = set()

    def _add_component(comp: dict) -> None:
        ref = comp["bom-ref"]
        if ref not in added_refs:
            added_refs.add(ref)
            components.append(comp)
            dependencies.append(ref)

    def _ensure_enc_component(cipher_str: str) -> str:
        spec = _parse_encryption_spec(cipher_str)
        enc_ref = spec["bom_ref"]
        if enc_ref not in added_refs:
            enc_crypto_props = {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": spec["primitive"],
                    "mode": spec["mode"],
                    "parameterSetIdentifier": spec["key_bits"],
                    "classicalSecurityLevel": spec["classical_level"],
                    "nistQuantumSecurityLevel": spec["quantum_level"],
                    "cryptoFunctions": ["encrypt", "decrypt"]
                }
            }
            if spec["oid"]:
                enc_crypto_props["oid"] = spec["oid"]
            _add_component({
                "type": "cryptographic-asset",
                "name": spec["name"],
                "bom-ref": enc_ref,
                "cryptoProperties": enc_crypto_props
            })
        return enc_ref

    # 1. Key Exchange Component (PQC hybrid/ML-KEM or actual Classical group e.g. X25519 / P-256)
    kex_name = "RSA"  # Default fallback only for non-PFS legacy RSA key exchange
    is_pqc = pqc_info.get("pqc_supported", False)
    group_name = (pqc_info.get("group_name") or "").strip()
    has_real_group = bool(group_name and group_name.lower() != "classical")

    if is_pqc:
        kex_name = group_name or "ML-KEM"
        kex_alg = "hybrid" if "x25519" in kex_name.lower() or "secp256r1" in kex_name.lower() else "ml-kem"
    elif has_real_group:
        kex_name = group_name
        kex_alg = "dh" if "ffdhe" in group_name.lower() or "dh" in group_name.lower() else "ecdh"
    elif "ECDHE" in cipher or tls_version in ("TLSv1.3", "TLS 1.3"):
        kex_name = "ECDHE"
        kex_alg = "ecdh"
    elif "DHE" in cipher:
        kex_name = "DHE"
        kex_alg = "dh"
    else:
        kex_alg = "rsa"

    curve_map = {
        "x25519": "X25519",
        "x448": "X448",
        "p-256": "secp256r1",
        "prime256v1": "secp256r1",
        "secp256r1": "secp256r1",
        "p-384": "secp384r1",
        "secp384r1": "secp384r1",
        "p-521": "secp521r1",
        "secp521r1": "secp521r1",
    }
    detected_curve = curve_map.get(kex_name.lower())

    kex_ref_slug = re.sub(r"[^a-z0-9._-]+", "-", kex_name.lower()).strip("-") or "unknown"
    kex_ref = f"pkg:generic/crypto/kex/{kex_ref_slug}@latest"
    kex_classical_lvl, kex_quantum_lvl, kex_param_id = _kex_security_levels(kex_name, is_pqc)
    alg_props = {
        "primitive": "kem" if is_pqc else "key-agree",
        "executionEnvironment": "software-plain-ram",
        "classicalSecurityLevel": kex_classical_lvl,
        "nistQuantumSecurityLevel": kex_quantum_lvl,
        "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"] if is_pqc else ["keygen", "keyderive"]
    }
    if kex_param_id:
        alg_props["parameterSetIdentifier"] = kex_param_id
    if detected_curve:
        alg_props["curve"] = detected_curve

    kex_crypto_props = {
        "assetType": "algorithm",
        "algorithmProperties": alg_props
    }
    kex_oid = _lookup_kex_oid(kex_name, is_pqc)
    if kex_oid:
        kex_crypto_props["oid"] = kex_oid

    kex_comp = {
        "type": "cryptographic-asset",
        "name": f"Key Exchange: {kex_name}",
        "bom-ref": kex_ref,
        "cryptoProperties": kex_crypto_props,
        "properties": [
            {"name": "pqc:supported", "value": str(bool(is_pqc)).lower()},
            {"name": "pqc:policy", "value": pqc_info.get("policy", "Classical Only")},
            {"name": "pqc:policy_code", "value": pqc_info.get("policy_code", "none")},
            {"name": "pqc:port", "value": str(port)},
        ]
    }
    _add_component(kex_comp)

    # 2. Primary Encryption Cipher Component
    primary_enc_ref = _ensure_enc_component(cipher)

    # 3. Certificate Signature Algorithm, Subject Public Key & X.509 Certificate Assets (Level 2 CBOM)
    sig_ref = None
    if cert_info and "signatureAlgorithm" in cert_info:
        sig_alg = cert_info["signatureAlgorithm"]
        sig_ref = f"pkg:generic/crypto/signature/{sig_alg.lower().replace(' ', '-')}@latest"
        sig_classical_lvl, sig_quantum_lvl = _sig_security_levels(sig_alg)
        sig_crypto_props = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "signature",
                "classicalSecurityLevel": sig_classical_lvl,
                "nistQuantumSecurityLevel": sig_quantum_lvl,
                "cryptoFunctions": ["sign", "verify"]
            }
        }
        sig_oid = cert_info.get("signatureAlgorithmOid") or SIG_OID_MAP.get(sig_alg.strip().lower())
        if sig_oid:
            sig_crypto_props["oid"] = sig_oid
        _add_component({
            "type": "cryptographic-asset",
            "name": f"Certificate Signature: {sig_alg}",
            "bom-ref": sig_ref,
            "cryptoProperties": sig_crypto_props
        })

    pubkey_ref = None
    pub_info = cert_info.get("publicKey") if isinstance(cert_info, dict) else None
    if isinstance(pub_info, dict) and pub_info.get("algorithm"):
        pk_slug = re.sub(r"[^a-z0-9._-]+", "-", str(pub_info.get("label") or pub_info["algorithm"]).lower()).strip("-")
        pubkey_alg_ref = f"pkg:generic/crypto/pubkey-alg/{pk_slug}@latest"
        pk_classical_lvl = _pubkey_classical_security_level(
            str(pub_info.get("algorithm") or ""),
            int(pub_info.get("size") or 0),
        )
        pk_alg_props = {
            "primitive": pub_info.get("primitive", "signature"),
            "classicalSecurityLevel": pk_classical_lvl,
            "nistQuantumSecurityLevel": 0,
            "cryptoFunctions": pub_info.get("cryptoFunctions", ["verify"]),
        }
        if pub_info.get("parameterSetIdentifier"):
            pk_alg_props["parameterSetIdentifier"] = str(pub_info["parameterSetIdentifier"])
        if pub_info.get("curve"):
            pk_alg_props["curve"] = pub_info["curve"]
        pk_crypto_props = {
            "assetType": "algorithm",
            "algorithmProperties": pk_alg_props,
        }
        if pub_info.get("oid"):
            pk_crypto_props["oid"] = pub_info["oid"]
        _add_component({
            "type": "cryptographic-asset",
            "name": f"Public Key Algorithm: {pub_info.get('label') or pub_info['algorithm']}",
            "bom-ref": pubkey_alg_ref,
            "cryptoProperties": pk_crypto_props,
        })

        host_slug = re.sub(r"[^a-z0-9._-]+", "-", bom_ref_host.lower()).strip("-") or "endpoint"
        pubkey_ref = f"pkg:generic/crypto/key/{host_slug}-pubkey@latest"
        rcm_props = {
            "type": "public-key",
            "algorithmRef": pubkey_alg_ref,
            "state": "deactivated" if cert_info.get("expired") else "active",
        }
        if pub_info.get("size"):
            rcm_props["size"] = int(pub_info["size"])
        if cert_info.get("notValidBefore"):
            rcm_props["creationDate"] = cert_info["notValidBefore"]
        if cert_info.get("notValidAfter"):
            rcm_props["expirationDate"] = cert_info["notValidAfter"]
        _add_component({
            "type": "cryptographic-asset",
            "name": f"Public Key: {pub_info.get('label') or pub_info['algorithm']}",
            "bom-ref": pubkey_ref,
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": rcm_props,
            },
        })

    if isinstance(cert_info, dict) and cert_info.get("subjectName") and cert_info.get("issuerName"):
        host_slug = re.sub(r"[^a-z0-9._-]+", "-", bom_ref_host.lower()).strip("-") or "endpoint"
        cert_ref = f"pkg:generic/crypto/certificate/{host_slug}@latest"
        cert_props = {
            "subjectName": cert_info["subjectName"],
            "issuerName": cert_info["issuerName"],
            "certificateFormat": "X.509",
            "certificateExtension": "der",
        }
        if cert_info.get("notValidBefore"):
            cert_props["notValidBefore"] = cert_info["notValidBefore"]
        if cert_info.get("notValidAfter"):
            cert_props["notValidAfter"] = cert_info["notValidAfter"]
        if sig_ref:
            cert_props["signatureAlgorithmRef"] = sig_ref
        if pubkey_ref:
            cert_props["subjectPublicKeyRef"] = pubkey_ref
        _add_component({
            "type": "cryptographic-asset",
            "name": f"X.509 Certificate: {cert_info['subjectName']}",
            "bom-ref": cert_ref,
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": cert_props,
            },
        })

    # 4. TLS Protocol Component(s) — emit all supported TLS versions (1.0 / 1.1 / 1.2 / 1.3) with cipherSuites
    supported_vers = []
    if isinstance(tls_versions, dict):
        for ver in ("1.0", "1.1", "1.2", "1.3"):
            info = tls_versions.get(ver)
            if isinstance(info, dict) and info.get("supported"):
                supported_vers.append((
                    ver,
                    bool(info.get("deprecated", ver in ("1.0", "1.1"))),
                    info.get("cipher") or (cipher if ver == tls_version.replace("TLSv", "").replace("TLS ", "").strip() else None),
                ))
    if not supported_vers:
        clean_ver = tls_version.replace("TLSv", "").replace("TLS ", "").strip() or "1.3"
        supported_vers.append((clean_ver, clean_ver in ("1.0", "1.1"), cipher if cipher != "Unknown" else None))

    for ver_str, is_dep, ver_cipher in supported_vers:
        tls_ref = f"pkg:generic/protocol/tls@{ver_str.lower().replace(' ', '')}"
        proto_props = {
            "type": "tls",
            "version": ver_str,
        }
        if ver_cipher and ver_cipher != "Unknown":
            ver_enc_ref = _ensure_enc_component(ver_cipher)
            cs_algs = [ver_enc_ref]
            if ver_str == "1.3" or "ECDHE" in ver_cipher.upper() or "DHE" in ver_cipher.upper():
                cs_algs = [kex_ref, ver_enc_ref]
            if sig_ref and ver_str != "1.3":
                cs_algs.append(sig_ref)
            proto_props["cipherSuites"] = [
                {
                    "name": ver_cipher,
                    "algorithms": cs_algs,
                }
            ]
        _add_component({
            "type": "cryptographic-asset",
            "name": f"TLSv{ver_str}" if ver_str[0].isdigit() else ver_str,
            "bom-ref": tls_ref,
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": proto_props,
            },
            "properties": [
                {"name": "tls:deprecated", "value": "true" if is_dep else "false"}
            ],
        })

    return cbom

import re
import subprocess

PQC_GROUPS = (
    "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:"
    "MLKEM768:MLKEM1024:MLKEM512:"
    "SecP256r1MLKEM512:x25519_mlkem512:p384_mlkem768:p521_mlkem1024:x448_mlkem768"
)

CLASSICAL_GROUPS = "X25519:P-256:P-384:P-521:ffdhe2048"

PQC_KEYWORDS = ("mlkem", "kyber", "frodo", "bike", "hqc", "sntrup")


import ipaddress

def _is_ip_literal(hostname: str) -> bool:
    try:
        ip = ipaddress.ip_address(hostname.strip("[]"))
        if (
            ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ValueError("Loopback or link-local IP addresses are not permitted.")
        return True
    except ValueError as exc:
        if "Loopback or link-local IP" in str(exc):
            raise
        return False


def _is_pqc_group_name(name: str) -> bool:
    if not name:
        return False
    low = name.lower()
    return any(k in low for k in PQC_KEYWORDS)


def _run_openssl_groups(hostname: str, port: int, groups: str, timeout: int = 6) -> dict:
    """Run openssl s_client with specified groups and parse negotiated group and TLS info."""
    is_ip = _is_ip_literal(hostname)
    connect_target = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and not hostname.startswith("[")) else f"{hostname}:{port}"
    cmd = [
        "openssl", "s_client",
        "-provider", "default",
        "-provider", "oqsprovider",
        "-connect", connect_target,
    ]
    if is_ip:
        cmd.append("-noservername")
    else:
        cmd.extend(["-servername", hostname])
    cmd.extend([
        "-groups", groups,
        "-tlsextdebug",
    ])
    process = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    out = process.stdout.decode("utf-8", errors="ignore") + process.stderr.decode("utf-8", errors="ignore")

    # Detect HelloRetryRequest (HRR) via key share extension length=2 (selected group) followed by full key share
    ks_exts = re.findall(r'TLS server extension "key share" \(id=51\), len=(\d+)', out)
    saw_hrr = len(ks_exts) >= 2 and ks_exts[0] == "2"

    tls_version = None
    cipher = None
    m_proto = re.search(r"New,\s*(TLSv[^\s,]+),\s*Cipher is\s*([^\s\r\n]+)", out)
    if m_proto:
        tls_version = m_proto.group(1).strip()
        cipher = m_proto.group(2).strip()
    else:
        m_ver = re.search(r"Protocol\s*:\s*([^\s\r\n]+)", out)
        m_cip = re.search(r"Cipher\s*:\s*([^\s\r\n]+)", out)
        if m_ver:
            tls_version = m_ver.group(1).strip()
        if m_cip and m_cip.group(1).strip() not in ("0000", "(NONE)"):
            cipher = m_cip.group(1).strip()

    m_pem = re.search(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----", out)
    cert_pem = m_pem.group(0) if m_pem else None

    m = re.search(r"Negotiated TLS1\.3 group:\s*([^\s\r\n]+)", out)
    if m:
        group = m.group(1).strip()
        if group and group != "<NULL>":
            return {
                "ok": True,
                "group": group,
                "is_pqc": _is_pqc_group_name(group),
                "saw_hrr": saw_hrr,
                "tls_version": tls_version,
                "cipher": cipher,
                "cert_pem": cert_pem,
            }

    m_temp = re.search(r"(?:Server|Peer) Temp Key:\s*([^\r\n]+)", out)
    if m_temp:
        key_info = m_temp.group(1).strip()
        parts = [p.strip() for p in key_info.split(",") if p.strip()]
        group = parts[1] if len(parts) >= 2 and parts[0].upper() in ("ECDH", "DH") else parts[0]
        return {
            "ok": True,
            "group": group,
            "is_pqc": _is_pqc_group_name(key_info),
            "saw_hrr": saw_hrr,
            "tls_version": tls_version,
            "cipher": cipher,
            "cert_pem": cert_pem,
        }

    return {
        "ok": False,
        "group": None,
        "is_pqc": False,
        "saw_hrr": saw_hrr,
        "tls_version": tls_version,
        "cipher": cipher,
        "cert_pem": cert_pem,
    }


def check_pqc_support(hostname: str, port: int = 443) -> dict:
    """Check if the server supports PQC key exchange and classify its PQC preference/enforcement policy."""
    try:
        # Probe 1: Offer only PQC groups to determine if the server supports PQC at all
        r1 = _run_openssl_groups(hostname, port, PQC_GROUPS, timeout=7)
        if not r1["ok"] or not r1["is_pqc"]:
            # Probe classical groups to identify the exact negotiated classical key exchange (e.g. X25519 / P-256)
            r_cls = _run_openssl_groups(hostname, port, CLASSICAL_GROUPS, timeout=6)
            cls_group = r_cls["group"] if (r_cls.get("ok") and r_cls.get("group")) else "Classical"
            cls_detail = (
                f"Classical key exchange negotiated ({cls_group}); PQC (ML-KEM) not supported"
                if cls_group != "Classical"
                else "Fallback to standard elliptic curve (e.g. X25519 / secp256r1) or PQC not supported"
            )
            return {
                "pqc_supported": False,
                "is_hrr": False,
                "group_name": cls_group,
                "policy": "Classical Only",
                "policy_code": "none",
                "details": cls_detail,
                "tls_version": r_cls.get("tls_version"),
                "cipher": r_cls.get("cipher"),
                "_cert_pem": r_cls.get("cert_pem"),
            }

        pqc_group = r1["group"]

        # Probe 2: Offer Classical groups FIRST (X25519 key share sent initially) and PQC group LAST
        # - If server picks X25519/P-256, server allows classical AND follows Client Preference.
        # - If server forces pqc_group (via HelloRetryRequest), server either prefers PQC or enforces PQC-only.
        r2 = _run_openssl_groups(hostname, port, f"X25519:P-256:P-384:{pqc_group}", timeout=6)
        if r2["ok"] and not r2["is_pqc"]:
            return {
                "pqc_supported": True,
                "is_hrr": False,
                "group_name": pqc_group,
                "policy": "Client-driven PQC",
                "policy_code": "client_preference",
                "details": (
                    f"Server follows client group order — uses classical ({r2['group']}) "
                    f"if offered first, and only uses {pqc_group} when the client prioritizes PQC."
                ),
                "tls_version": r1.get("tls_version"),
                "cipher": r1.get("cipher"),
                "_cert_pem": r1.get("cert_pem"),
            }

        # Probe 3: Offer Classical groups ONLY to distinguish PQC first (legacy fallback) vs PQC only
        r3 = _run_openssl_groups(hostname, port, CLASSICAL_GROUPS, timeout=6)
        if r3["ok"] and r3["group"]:
            return {
                "pqc_supported": True,
                "is_hrr": True,
                "group_name": pqc_group,
                "policy": "PQC first (legacy fallback)",
                "policy_code": "server_preference",
                "details": (
                    f"Server prioritizes {pqc_group} over classical via HelloRetryRequest "
                    f"(Classical fallback: {r3['group']})"
                ),
                "tls_version": r1.get("tls_version"),
                "cipher": r1.get("cipher"),
                "_cert_pem": r1.get("cert_pem"),
            }

        return {
            "pqc_supported": True,
            "is_hrr": True,
            "group_name": pqc_group,
            "policy": "PQC only",
            "policy_code": "pqc_only",
            "details": f"Server strictly enforces PQC ({pqc_group}) and rejects classical key exchange",
            "tls_version": r1.get("tls_version"),
            "cipher": r1.get("cipher"),
            "_cert_pem": r1.get("cert_pem"),
        }
    except subprocess.TimeoutExpired:
        return {
            "pqc_supported": False,
            "is_hrr": False,
            "group_name": "Classical",
            "policy": "Classical Only",
            "policy_code": "none",
            "error": "Connection timed out",
        }
    except Exception as e:
        return {
            "pqc_supported": False,
            "is_hrr": False,
            "group_name": "Classical",
            "policy": "Classical Only",
            "policy_code": "none",
            "error": str(e),
        }


LEGACY_TLS_CIPHERS = (
    (0xC014, "ECDHE-RSA-AES256-SHA"),
    (0xC013, "ECDHE-RSA-AES128-SHA"),
    (0xC00A, "ECDHE-ECDSA-AES256-SHA"),
    (0xC009, "ECDHE-ECDSA-AES128-SHA"),
    (0x0039, "DHE-RSA-AES256-SHA"),
    (0x0033, "DHE-RSA-AES128-SHA"),
    (0x0035, "AES256-SHA"),
    (0x002F, "AES128-SHA"),
    (0xC012, "ECDHE-RSA-DES-CBC3-SHA"),
    (0xC008, "ECDHE-ECDSA-DES-CBC3-SHA"),
    (0x000A, "DES-CBC3-SHA"),
    (0x0005, "RC4-SHA"),
    (0x0004, "RC4-MD5"),
)
LEGACY_TLS_CIPHER_NAMES = dict(LEGACY_TLS_CIPHERS)


def _raw_tls_version_probe(hostname: str, port: int, version_tuple: tuple[int, int], timeout: int = 5) -> dict:
    """Send a raw TLS 1.0 (3,1) or TLS 1.1 (3,2) ClientHello and verify ServerHello version."""
    is_ip = _is_ip_literal(hostname)
    major, minor = version_tuple
    ver_bytes = bytes([major, minor])

    ciphers_bytes = b"".join(struct.pack("!H", cid) for cid, _ in LEGACY_TLS_CIPHERS)
    exts = bytearray()
    if not is_ip:
        host_b = hostname.encode("ascii", errors="ignore")
        sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        exts += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    # supported_groups (secp256r1, secp384r1, secp521r1)
    groups_data = struct.pack("!HHHH", 6, 0x0017, 0x0018, 0x0019)
    exts += struct.pack("!HH", 0x000A, len(groups_data)) + groups_data
    # ec_point_formats (uncompressed)
    exts += struct.pack("!HHBB", 0x000B, 2, 1, 0)
    # renegotiation_info (empty)
    exts += struct.pack("!HHB", 0xFF01, 1, 0)

    body = (
        ver_bytes
        + os.urandom(32)
        + b"\x00"
        + struct.pack("!H", len(ciphers_bytes)) + ciphers_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(exts)) + bytes(exts)
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16" + ver_bytes + struct.pack("!H", len(hs)) + hs

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(record)
            hdr = b""
            while len(hdr) < 5:
                chunk = sock.recv(5 - len(hdr))
                if not chunk:
                    return {"supported": False, "cipher": None}
                hdr += chunk
            content_type, rec_maj, rec_min, rec_len = struct.unpack("!BBBH", hdr)
            if content_type != 0x16 or rec_len < 42 or rec_len > 16384:
                return {"supported": False, "cipher": None}
            payload = b""
            while len(payload) < rec_len:
                chunk = sock.recv(rec_len - len(payload))
                if not chunk:
                    break
                payload += chunk
            if len(payload) < 42 or payload[0] != 0x02:
                return {"supported": False, "cipher": None}
            srv_maj, srv_min = payload[4], payload[5]
            if (srv_maj, srv_min) != version_tuple:
                return {"supported": False, "cipher": None}
            sid_len = payload[38]
            cipher_offset = 39 + sid_len
            cipher_name = None
            if len(payload) >= cipher_offset + 2:
                cid = struct.unpack("!H", payload[cipher_offset:cipher_offset + 2])[0]
                cipher_name = LEGACY_TLS_CIPHER_NAMES.get(cid, f"0x{cid:04X}")
            return {"supported": True, "cipher": cipher_name}
    except Exception:
        return {"supported": False, "cipher": None}


def _probe_single_tls_version(hostname: str, port: int, ver_label: str, timeout: int = 5) -> dict:
    """Probe whether target accepts a specific TLS protocol version ('1.0', '1.1', '1.2', '1.3')."""
    if ver_label in ("1.0", "1.1"):
        vt = (3, 1) if ver_label == "1.0" else (3, 2)
        raw = _raw_tls_version_probe(hostname, port, vt, timeout=timeout)
        return {"supported": bool(raw.get("supported")), "cipher": raw.get("cipher"), "deprecated": True}

    is_ip = _is_ip_literal(hostname)
    connect_target = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and not hostname.startswith("[")) else f"{hostname}:{port}"

    flag = "-tls1_2" if ver_label == "1.2" else "-tls1_3"
    expected_proto = ("TLSv1.2",) if ver_label == "1.2" else ("TLSv1.3",)

    cmd = ["openssl", "s_client"]
    if ver_label == "1.3":
        cmd.extend(["-provider", "default", "-provider", "oqsprovider"])
    cmd.extend(["-connect", connect_target])
    if is_ip:
        cmd.append("-noservername")
    else:
        cmd.extend(["-servername", hostname])
    cmd.append(flag)
    if ver_label == "1.3":
        cmd.extend(["-groups", f"{PQC_GROUPS}:{CLASSICAL_GROUPS}"])

    try:
        proc = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
        out = proc.stdout.decode("utf-8", errors="ignore") + proc.stderr.decode("utf-8", errors="ignore")
        proto = None
        cipher = None
        m_proto = re.search(r"New,\s*(TLSv[^\s,]+),\s*Cipher is\s*([^\s\r\n]+)", out)
        if m_proto:
            proto = m_proto.group(1).strip()
            cipher = m_proto.group(2).strip()
        else:
            m_ver = re.search(r"Protocol\s*:\s*([^\s\r\n]+)", out)
            m_cip = re.search(r"Cipher\s*:\s*([^\s\r\n]+)", out)
            if m_ver:
                proto = m_ver.group(1).strip()
            if m_cip and m_cip.group(1).strip() not in ("0000", "(NONE)"):
                cipher = m_cip.group(1).strip()
        if proto in expected_proto and cipher and cipher not in ("0000", "(NONE)"):
            return {"supported": True, "cipher": cipher, "deprecated": False}
    except Exception:
        pass

    return {"supported": False, "cipher": None, "deprecated": False}


def check_tls_versions(hostname: str, port: int = 443) -> dict:
    """Actively probe TLS 1.0, 1.1, 1.2, and 1.3 in parallel."""
    versions = ("1.0", "1.1", "1.2", "1.3")
    results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        future_map = {
            pool.submit(_probe_single_tls_version, hostname, port, v, 5): v
            for v in versions
        }
        for fut, ver in future_map.items():
            try:
                results[ver] = fut.result()
            except Exception:
                results[ver] = {"supported": False, "cipher": None, "deprecated": ver in ("1.0", "1.1")}
    return {v: results.get(v, {"supported": False, "cipher": None, "deprecated": v in ("1.0", "1.1")}) for v in versions}


def generate_cbom(uri: str) -> dict:
    """Main entrypoint to generate CBOM for a given URI."""
    if "://" not in uri:
        uri = "https://" + uri.strip()
    parsed = urlparse(uri)
    hostname = parsed.hostname
    port = parsed.port or 443
    
    if not hostname:
        raise ValueError("Invalid URI")
    is_ip = _is_ip_literal(hostname)
        
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    
    tls_version = "Unknown"
    cipher = "Unknown"
    cert_info = {}
    conn_error = None
    
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=None if is_ip else hostname) as ssock:
                tls_version = ssock.version()
                cipher = ssock.cipher()[0]
                cert = ssock.getpeercert(binary_form=True)
                try:
                    from cryptography import x509
                    from cryptography.hazmat.backends import default_backend
                    parsed_cert = x509.load_der_x509_certificate(cert, default_backend())
                    cert_info = _extract_x509_cert_info(parsed_cert)
                except ImportError:
                    cert_info["signatureAlgorithm"] = "sha256WithRSAEncryption"
                    cert_info["signatureAlgorithmOid"] = "1.2.840.113549.1.1.11"
    except Exception as e:
        conn_error = e
        
    pqc_info = check_pqc_support(hostname, port)
    fallback_pem = pqc_info.pop("_cert_pem", None)
    if not cert_info.get("subjectName") and fallback_pem:
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
            parsed_cert = x509.load_pem_x509_certificate(fallback_pem.encode("ascii", errors="ignore"), default_backend())
            cert_info = _extract_x509_cert_info(parsed_cert)
        except Exception:
            pass

    tls_versions = check_tls_versions(hostname, port)
    if pqc_info.get("pqc_supported") and not tls_versions.get("1.3", {}).get("supported"):
        tls_versions["1.3"] = {
            "supported": True,
            "cipher": pqc_info.get("cipher") or "TLS_AES_256_GCM_SHA384",
            "deprecated": False,
        }
    supported_tls_versions = [v for v in ("1.0", "1.1", "1.2", "1.3") if tls_versions.get(v, {}).get("supported")]
    has_deprecated_tls = any(v in ("1.0", "1.1") for v in supported_tls_versions)

    if conn_error is not None:
        if pqc_info.get("pqc_supported"):
            tls_version = pqc_info.get("tls_version") or "TLSv1.3"
            cipher = pqc_info.get("cipher") or "TLS_AES_256_GCM_SHA384"
        elif supported_tls_versions:
            highest = supported_tls_versions[-1]
            tls_version = f"TLSv{highest}"
            cipher = tls_versions[highest].get("cipher") or "Unknown"
        else:
            raise RuntimeError(f"Connection failed: {conn_error}")
    
    endpoint_label = f"[{hostname}]:{port}" if (is_ip and ":" in hostname and port != 443) else (f"{hostname}:{port}" if port != 443 else hostname)
    cbom = build_cyclonedx_cbom(
        hostname,
        tls_version,
        cipher,
        cert_info,
        pqc_info,
        port=port,
        tls_versions=tls_versions,
    )
    
    return {
        "hostname": endpoint_label,
        "host": hostname,
        "port": port,
        "tls_version": tls_version,
        "tls_versions": tls_versions,
        "supported_tls_versions": supported_tls_versions,
        "has_deprecated_tls": has_deprecated_tls,
        "cipher": cipher,
        "pqc": pqc_info,
        "cbom": cbom,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
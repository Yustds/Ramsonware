"""
Motor matemático de CanaryShield EDR.

Entropía de Shannon sobre los bytes de un archivo:

    H(X) = - Σ_{i=0}^{255} P(x_i) · log2 P(x_i)

donde P(x_i) es la frecuencia relativa del byte de valor ``i``. El resultado
está acotado en [0.00, 8.00] bits/byte:

* Texto plano, CSV, JSON, SQL, logs ......... ~3.5 – 5.5 bits/byte
* Archivos comprimidos (zip, png, jpg) ...... ~7.0 – 7.9 bits/byte
* Datos cifrados (AES, ChaCha20) ............ ~7.9 – 8.0 bits/byte

Un salto brusco de la entropía de un documento por encima de 7.50 es un
indicador conductual muy fuerte de cifrado por ransomware.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True)
class FileFingerprint:
    """Huella de un archivo: entropía, hash SHA-256 y tamaño en bytes."""

    entropy: float
    sha256: str
    size: int


def shannon_entropy(data: bytes) -> float:
    """Calcula la entropía de Shannon (bits/byte) de una secuencia de bytes."""
    if not data:
        return 0.0
    counts = Counter(data)  # Conteo en C: rápido incluso para archivos grandes
    frequencies = [counts.get(i, 0) for i in range(256)]
    return _entropy_from_frequencies(frequencies, len(data))


def _entropy_from_frequencies(frequencies: list[int], total: int) -> float:
    """Aplica H(X) = -Σ P(x_i)·log2 P(x_i) a una tabla de 256 frecuencias."""
    if total == 0:
        return 0.0
    entropy = 0.0
    for count in frequencies:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    # Redondeo y acotado defensivo al rango teórico [0, 8].
    return round(min(max(entropy, 0.0), 8.0), 4)


def sha256_bytes(data: bytes) -> str:
    """Hash SHA-256 en hexadecimal de un bloque de bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Hash SHA-256 en hexadecimal de un archivo, leído por bloques."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze_file(path: str | Path) -> FileFingerprint:
    """
    Lee el archivo UNA sola vez y devuelve a la vez su entropía de Shannon,
    su hash SHA-256 y su tamaño. Es la función que usan el monitor y el
    dashboard para cada archivo de ``workspace_demo/``.
    """
    counts: Counter[int] = Counter()
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
            total += len(chunk)
            counts.update(chunk)
    frequencies = [counts.get(i, 0) for i in range(256)]
    return FileFingerprint(
        entropy=_entropy_from_frequencies(frequencies, total),
        sha256=digest.hexdigest(),
        size=total,
    )


def file_entropy(path: str | Path) -> tuple[float, str]:
    """Atajo que devuelve ``(entropía, sha256)`` de un archivo."""
    fingerprint = analyze_file(path)
    return fingerprint.entropy, fingerprint.sha256


def classify_entropy(value: float, warning: float = 6.5, critical: float = 7.5) -> str:
    """Clasifica una entropía en 'low', 'medium' o 'high' para la interfaz."""
    if value > critical:
        return "high"
    if value >= warning:
        return "medium"
    return "low"

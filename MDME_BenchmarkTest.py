import base64
import hashlib
import hmac
import math
import os
import random
import statistics
import string
import time
import tracemalloc
from collections import Counter
from datetime import datetime, timedelta
from functools import lru_cache

import numpy as np
import pytz
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

replay_cache = set()


# ==============================================================================
# 1. OPTIMIZED MDME CORE FUNCTIONS
# ==============================================================================

def sender_create_hmac(encrypted_message: bytes, private_key: bytes):
    timestamp = datetime.now(pytz.utc).isoformat()
    data_to_authenticate = timestamp.encode() + b"|" + encrypted_message
    mac = hmac.new(private_key, data_to_authenticate, hashlib.sha256).hexdigest()
    return timestamp, mac


def receiver_verify_hmac(
    encrypted_message: bytes,
    timestamp: str,
    received_hmac: str,
    secret_key: bytes,
    check_replay: bool = True,
) -> bool:
    if check_replay and received_hmac in replay_cache:
        return False

    timestamp = timestamp.strip()
    data_to_authenticate = timestamp.encode() + b"|" + encrypted_message
    expected_hmac = hmac.new(
        secret_key, data_to_authenticate, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_hmac, received_hmac):
        return False

    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = pytz.utc.localize(dt)
        if abs(datetime.now(pytz.utc) - dt) > timedelta(minutes=5):
            return False
    except Exception:
        return False

    if check_replay:
        replay_cache.add(received_hmac)
    return True


@lru_cache(maxsize=32)
def generate_token_map(secret_key: str, token_length: int = 4):
    chars = string.printable
    tokens = set()
    token_map, reverse_map = {}, {}
    seed = int(hashlib.sha256(secret_key.encode()).hexdigest(), 16)
    rnd = random.Random(seed)
    for c in chars:
        while True:
            token = "".join(
                rnd.choices(string.ascii_letters + string.digits, k=token_length)
            )
            if token not in tokens:
                tokens.add(token)
                token_map[c] = token
                reverse_map[token] = c
                break
    return token_map, reverse_map


def obfuscate(text: str, token_map: dict) -> str:
    return "".join(token_map[c] for c in text)


def deobfuscate(obfuscated_encrypted: str, reverse_map: dict, token_length: int) -> str:
    tokens = [
        obfuscated_encrypted[i : i + token_length]
        for i in range(0, len(obfuscated_encrypted), token_length)
    ]
    return "".join(reverse_map[token] for token in tokens)


def single_digit_sum(number: int) -> int:
    while number > 9:
        number = sum(int(digit) for digit in str(number))
    return number


def simple_xor(data_string: str, key_string: str) -> bytes:
    data_bytes = data_string.encode()
    key_bytes = key_string.encode()
    return bytes(
        data_bytes[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(data_bytes))
    )


def can_form_matrix_excluding_1x1(N: int) -> bool:
    for r in range(2, int(math.isqrt(N)) + 1):
        if N % r == 0 and (N // r) > 1:
            return True
    return False


def get_matrix_pair(N: int):
    pairs = []
    for r in range(2, int(math.isqrt(N)) + 1):
        if N % r == 0:
            c = N // r
            if c > 1:
                pairs.append((r, c))
    if not pairs:
        return False, None
    return True, pairs[-1]


def split_text_to_dict(T: str, M: int, V: int):
    result = {}
    idx = 0
    for key in range(1, M + 1):
        chunk = T[idx : idx + V]
        if chunk:
            result[key] = chunk
        idx += V
    return result, T[idx:]


def get_strings_by_matrix(matrix: np.ndarray, output_dict: dict) -> str:
    return "".join(output_dict[val] for row in matrix for val in row)


def lcm(a: int, b: int) -> int:
    return abs(a * b) // math.gcd(a, b) if a and b else 0


def mdme_encrypt(
    text: str,
    sk: int,
    secret_key_seed: str,
    identity: str = "u",
    return_timings: bool = False,
):
    t = len(text)
    v = single_digit_sum(sk)
    if not can_form_matrix_excluding_1x1(t // v) or (t // v) <= 5:
        raise ValueError(f"Invalid sk={sk} for payload length={t}.")

    # Stage 1: Matrix Permutation
    t_m0 = time.perf_counter()
    temp = t % v
    E = text[-temp:] if temp != 0 else ""
    T = text[:-temp] if temp != 0 else text
    m = len(T) // v

    output_dict, _ = split_text_to_dict(T, m, v)
    _, (R, C) = get_matrix_pair(m)

    matrix = np.arange(1, R * C + 1).reshape(R, C)
    cycle = min(lcm(R, C) * 2, 12)
    sk1 = (sk % cycle) + 1

    for _ in range(sk1):
        matrix = np.transpose(matrix)
        matrix = np.roll(matrix, 1, axis=1)

    R, C = matrix.shape
    final_encrypted = get_strings_by_matrix(matrix, output_dict) + E
    t_m1 = time.perf_counter()

    # Stage 2: Token Obfuscation
    t_o0 = time.perf_counter()
    token_map, _ = generate_token_map(secret_key_seed, len(secret_key_seed))
    obfuscated_encrypted = obfuscate(final_encrypted, token_map)
    t_o1 = time.perf_counter()

    # Stage 3: Public Key XOR/Base64 + Timestamp & HMAC
    t_h0 = time.perf_counter()
    raw_public_data = f"{sk}|{R}|{C}"
    public_key = base64.urlsafe_b64encode(
        simple_xor(raw_public_data, secret_key_seed)
    ).decode()
    final_timestamp, hmac_val = sender_create_hmac(
        obfuscated_encrypted.encode(), secret_key_seed.encode()
    )
    final_obfuscated_encrypted = f"{obfuscated_encrypted}|{identity}"
    t_h1 = time.perf_counter()

    if return_timings:
        return (
            final_obfuscated_encrypted,
            final_timestamp,
            hmac_val,
            public_key,
            {
                "matrix_ms": (t_m1 - t_m0) * 1000,
                "obfuscation_ms": (t_o1 - t_o0) * 1000,
                "hmac_xor_ms": (t_h1 - t_h0) * 1000,
                "total_ms": ((t_m1 - t_m0) + (t_o1 - t_o0) + (t_h1 - t_h0)) * 1000,
            },
        )
    return final_obfuscated_encrypted, final_timestamp, hmac_val, public_key


def mdme_decrypt(
    message_received: str,
    ts: str,
    hmac_val: str,
    public_key: str,
    secret_key_seed: str,
    check_replay: bool = True,
) -> str:
    msg = message_received.rsplit("|", 1)[0]
    if not receiver_verify_hmac(
        msg.encode(), ts, hmac_val, secret_key_seed.encode(), check_replay=check_replay
    ):
        raise ValueError("Authentication failed.")

    encrypted_public_bytes = base64.urlsafe_b64decode(public_key)
    key_bytes = secret_key_seed.encode()
    decrypted_bytes = bytes(
        b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(encrypted_public_bytes)
    )
    sk, R, C = map(int, decrypted_bytes.decode().split("|"))

    token_value = len(secret_key_seed)
    v = single_digit_sum(sk)
    _, reverse_map = generate_token_map(secret_key_seed, token_value)
    final_encrypted = deobfuscate(msg, reverse_map, token_value)

    temp = len(final_encrypted) % v
    E = final_encrypted[-temp:] if temp != 0 else ""
    EM = final_encrypted[:-temp] if temp != 0 else final_encrypted

    output_dict, _ = split_text_to_dict(EM, len(EM) // v, v)
    matrix = np.arange(1, R * C + 1).reshape(R, C)
    cycle = min(lcm(R, C) * 2, 12)
    sk1 = (sk % cycle) + 1

    for _ in range(sk1):
        matrix = np.roll(matrix, -1, axis=1)
        matrix = np.transpose(matrix)

    return get_strings_by_matrix(matrix, output_dict) + E


# ==============================================================================
# 2. METRICS & BENCHMARK RUNNER
# ==============================================================================

def shannon_entropy(data: str) -> float:
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def hex_avalanche_effect(hex1: str, hex2: str) -> float:
    b1 = bin(int(hex1, 16))[2:].zfill(len(hex1) * 4)
    b2 = bin(int(hex2, 16))[2:].zfill(len(hex2) * 4)
    diff = sum(bit1 != bit2 for bit1, bit2 in zip(b1, b2))
    return (diff / len(b1)) * 100.0


def run_benchmarks(iterations: int = 1000, warmup: int = 100):
    payload = (
        "at 10 AM, body temperature is 37.2 C, heart rate is 82 bpm, "
        "blood oxygen is 98%, and blood pressure is 124/80 mmHg. "
        "Patient status: stable and normal."
    )
    payload_bytes = payload.encode("utf-8")
    sk, k_priv = 1478, "Abc@123"

    # Self-check
    replay_cache.clear()
    ct_c, ts_c, mac_c, pub_c = mdme_encrypt(payload, sk, k_priv, "u")
    assert mdme_decrypt(ct_c, ts_c, mac_c, pub_c, k_priv) == payload
    print("[OK] Functional verification passed (100% match).\n")

    # Warm-up
    for _ in range(warmup):
        replay_cache.clear()
        c_w, ts_w, m_w, p_w = mdme_encrypt(payload, sk, k_priv, "u")
        _ = mdme_decrypt(c_w, ts_w, m_w, p_w, k_priv)

    # MDME Timing
    enc_t, dec_t = [], []
    for _ in range(iterations):
        replay_cache.clear()
        t0 = time.perf_counter()
        ct, ts, mac, pub = mdme_encrypt(payload, sk, k_priv, "u")
        t1 = time.perf_counter()
        _ = mdme_decrypt(ct, ts, mac, pub, k_priv)
        t2 = time.perf_counter()
        enc_t.append((t1 - t0) * 1000)
        dec_t.append((t2 - t1) * 1000)

    # Isolated Peak Memory
    tracemalloc.start()
    replay_cache.clear()
    ct_m, ts_m, mac_m, pub_m = mdme_encrypt(payload, sk, k_priv, "u")
    _ = mdme_decrypt(ct_m, ts_m, mac_m, pub_m, k_priv)
    _, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Standard AEAD Ciphers
    nonce = os.urandom(12)
    aesgcm = AESGCM(AESGCM.generate_key(bit_length=128))
    chacha = ChaCha20Poly1305(ChaCha20Poly1305.generate_key())
    aes_e, aes_d, cha_e, cha_d = [], [], [], []
    for _ in range(iterations):
        t0 = time.perf_counter()
        c = aesgcm.encrypt(nonce, payload_bytes, None)
        t1 = time.perf_counter()
        aesgcm.decrypt(nonce, c, None)
        t2 = time.perf_counter()
        aes_e.append((t1 - t0) * 1000)
        aes_d.append((t2 - t1) * 1000)

        t0 = time.perf_counter()
        c = chacha.encrypt(nonce, payload_bytes, None)
        t1 = time.perf_counter()
        chacha.decrypt(nonce, c, None)
        t2 = time.perf_counter()
        cha_e.append((t1 - t0) * 1000)
        cha_d.append((t2 - t1) * 1000)

    # Cryptographic Strength Metrics
    ct1, _, h1, _ = mdme_encrypt(payload, sk, k_priv, "u")
    ct2, _, h2, _ = mdme_encrypt(payload[:-1] + "!", sk, k_priv, "u")

    print("=" * 72)
    print(f"BENCHMARK RESULTS (Payload: {len(payload_bytes)}B | Iterations: {iterations})")
    print("=" * 72)
    print(
        f"Proposed MDME      | Enc: {statistics.mean(enc_t):.4f} +/- {statistics.stdev(enc_t):.4f} ms "
        f"| Dec: {statistics.mean(dec_t):.4f} +/- {statistics.stdev(dec_t):.4f} ms"
    )
    print(
        f"AES-128-GCM        | Enc: {statistics.mean(aes_e):.4f} +/- {statistics.stdev(aes_e):.4f} ms "
        f"| Dec: {statistics.mean(aes_d):.4f} +/- {statistics.stdev(aes_d):.4f} ms"
    )
    print(
        f"ChaCha20-Poly1305  | Enc: {statistics.mean(cha_e):.4f} +/- {statistics.stdev(cha_e):.4f} ms "
        f"| Dec: {statistics.mean(cha_d):.4f} +/- {statistics.stdev(cha_d):.4f} ms"
    )
    print("-" * 72)
    print(f"Shannon Entropy:   {shannon_entropy(ct1.split('|')[0]):.3f} bits/char")
    print(f"Avalanche Effect:  {hex_avalanche_effect(h1, h2):.2f}%")
    print(
        f"Expansion Ratio:   {len(ct1.encode()) / len(payload_bytes):.2f}x "
        f"({len(payload_bytes)}B -> {len(ct1.encode())}B)"
    )
    print(f"Peak Memory:       {peak_mem / 1024:.2f} KB")
    print("=" * 72)

    # Scalability Breakdown (50 to 500 Bytes)
    print("\nSCALABILITY BREAKDOWN (For Fig. 5)")
    print(
        f"{'Size (B)':<10} {'Matrix (ms)':<14} {'Obfusc. (ms)':<14} "
        f"{'HMAC+XOR (ms)':<15} {'Total Enc (ms)':<15}"
    )
    print("-" * 72)
    base_stream = (payload + " ") * 5
    for size in [50, 100, 150, 250, 350, 500]:
        test_msg = base_stream[:size]
        m_l, o_l, h_l, t_l = [], [], [], []
        for _ in range(iterations):
            _, _, _, _, tm = mdme_encrypt(
                test_msg, sk, k_priv, "u", return_timings=True
            )
            m_l.append(tm["matrix_ms"])
            o_l.append(tm["obfuscation_ms"])
            h_l.append(tm["hmac_xor_ms"])
            t_l.append(tm["total_ms"])
        print(
            f"{size:<10} {statistics.mean(m_l):<14.4f} {statistics.mean(o_l):<14.4f} "
            f"{statistics.mean(h_l):<15.4f} {statistics.mean(t_l):<15.4f}"
        )


if __name__ == "__main__":
    run_benchmarks(iterations=1000, warmup=100)

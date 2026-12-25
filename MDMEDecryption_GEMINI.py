import base64
import hashlib
import hmac
import math
import os
import random
import string
from datetime import datetime, timedelta
from functools import lru_cache

import numpy as np
import pytz

# Persistent local replay cache so duplicate packets are blocked across separate runs
CACHE_FILE = ".mdme_replay_cache.txt"


def load_replay_cache() -> set:
    if not os.path.exists(CACHE_FILE):
        return set()
    with open(CACHE_FILE, "r", encoding="utf-8") as f:
        return {line.strip() for line in f if line.strip()}


def save_to_replay_cache(mac: str):
    replay_cache.add(mac)
    with open(CACHE_FILE, "a", encoding="utf-8") as f:
        f.write(mac + "\n")


replay_cache = load_replay_cache()


# === STEP 1-3: HMAC, Replay, and UTC Freshness Verification ===
def receiver_verify_hmac(
    encrypted_message: bytes, timestamp: str, received_hmac: str, secret_key: bytes
) -> bool:
    # 1. Check Replay Cache first
    if received_hmac in replay_cache:
        print("\nReplay is detected here! This message is already processed.")
        return False

    # 2. Recreate exact authenticated payload (T_UTC | C_obf)
    timestamp = timestamp.strip()
    data_to_authenticate = timestamp.encode() + b"|" + encrypted_message

    # 3. Verify HMAC-SHA256 digest in constant time
    expected_hmac = hmac.new(
        secret_key, data_to_authenticate, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected_hmac, received_hmac):
        print("\nHMAC value is mismatched!")
        return False

    # 4. Enforce strict 5-minute UTC freshness window
    try:
        ts_clean = timestamp.replace("Z", "+00:00")
        dt = datetime.fromisoformat(ts_clean)
        if dt.tzinfo is None:
            dt = pytz.utc.localize(dt)

        now = datetime.now(pytz.utc)
        if abs(now - dt) > timedelta(minutes=5):
            print("Timestamp is expired. This message was encrypted a long time ago.")
            return False
    except Exception as e:
        print(f"Time Parsing Error: {e}")
        return False

    # 5. Authenticated: record HMAC in persistent replay cache
    print("Message is authenticated successfully.")
    save_to_replay_cache(received_hmac)
    return True


# === STEP 4-5: Session-Cached Token De-obfuscation ===
@lru_cache(maxsize=32)
def generate_token_map(secret_key: str, token_length: int = 4):
    """Generate and cache deterministic token map and reverse map from private key."""
    chars = string.printable
    tokens = set()
    token_map = {}
    reverse_map = {}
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


def deobfuscate(
    obfuscated_encrypted: str, reverse_map: dict, token_length: int = 4
) -> str:
    """Split ciphertext into tokens of length |K_priv| and apply inverse map (Eq. 11)."""
    if len(obfuscated_encrypted) % token_length != 0:
        raise ValueError("Invalid ciphertext length for token de-obfuscation.")
    tokens = [
        obfuscated_encrypted[i : i + token_length]
        for i in range(0, len(obfuscated_encrypted), token_length)
    ]
    return "".join(reverse_map[token] for token in tokens)


# === Optimized Inverse Matrix Operations ===
def single_digit_sum(number: int) -> int:
    while number > 9:
        number = sum(int(digit) for digit in str(number))
    return number


def swap_columns_right_to_left(matrix: np.ndarray) -> np.ndarray:
    """Vectorized right-to-left circular column shift (inverse of encryption)."""
    return np.roll(matrix, -1, axis=1)


def split_text_to_dict(T: str, M: int, V: int):
    result = {}
    idx = 0
    for key in range(1, M + 1):
        chunk = T[idx : idx + V]
        if chunk:
            result[key] = chunk
        idx += V
    temp = T[idx:]
    return result, temp


def get_strings_by_matrix(matrix: np.ndarray, output_dict: dict) -> str:
    result = []
    for row in matrix:
        for val in row:
            result.append(output_dict[val])
    return "".join(result)


def lcm(a: int, b: int) -> int:
    return abs(a * b) // math.gcd(a, b) if a and b else 0


# === Clinically Realistic Identity-Aware Decoy Messages ===
medical_messages_user = [
    "At 9 AM, blood pressure is 126/82 mmHg and heart rate is 76 bpm.",
    "Body temperature is 37.1 C, blood oxygen level is 98%, status normal.",
    "At 2 PM, blood oxygen level is 97%, pulse rate is 80 bpm.",
    "At 4 PM, heart rate is 84 bpm and body temperature is 36.9 C.",
    "Blood pressure remained steady around 128/84 mmHg throughout the day.",
]

medical_messages_healthcare = [
    "Suggestion - Your latest vital reports are stable; continue regular hydration.",
    "Suggestion - Mild blood pressure fluctuation noted; reduce sodium intake.",
    "Alert - Please schedule a routine follow-up consultation this week.",
    "Suggestion - Reports look normal, but continue limiting excess salt and sugar.",
    "Alert - Minor heart rate elevation detected; rest and monitor readings closely.",
]


def trigger_decoy(sender_id: str):
    """Identity-Aware Decoy Protocol: silently return a plausible fake message."""
    print("Checking all input values.................")
    if sender_id == "u":
        print(
            "\nYou received following message from the sender:",
            random.choice(medical_messages_user),
        )
    else:
        print(
            "\nYou received following message from the sender:",
            random.choice(medical_messages_healthcare),
        )


# === MAIN DECRYPTION ===
def decrypt_message(
    obfuscated_encrypted: str, sk: int, R: int, C: int, secret_key_seed: str
):
    token_value = len(secret_key_seed)
    v = single_digit_sum(sk)
    _, reverse_map = generate_token_map(secret_key_seed, token_value)

    # De-obfuscate (Eq. 11)
    final_encrypted = deobfuscate(obfuscated_encrypted, reverse_map, token_value)

    # Separate any remaining trailing characters safely
    temp = len(final_encrypted) % v
    if temp != 0:
        E = final_encrypted[-temp:]
        EM = final_encrypted[:-temp]
    else:
        E = ""
        EM = final_encrypted

    m = len(EM) // v
    output_dict, _ = split_text_to_dict(EM, m, v)

    matrix = np.arange(1, R * C + 1).reshape(R, C)

    # Bounded symmetric permutation rounds (matches Eq. 4 in encryption)
    cycle = min(lcm(R, C) * 2, 12)
    sk1 = (sk % cycle) + 1

    # Decryption: Undo operations in reverse order (Shift Right-to-Left -> Transpose)
    for _ in range(sk1):
        matrix = swap_columns_right_to_left(matrix)
        matrix = np.transpose(matrix)

    DM = get_strings_by_matrix(matrix, output_dict)
    print(f"\nYou received following message from the sender: {DM + E}")


def main():
    print("Decryption process starts")

    attempts = 0
    # Randomized failure threshold prevents attackers from fingerprinting lockout limits
    max_attempts = random.randint(2, 9)

    while attempts < max_attempts:
        print("\nEnter the received values one by one")
        message_received = input("Encrypted Message: ").strip()

        # Safely extract ciphertext and sender identity (Eq. 10)
        if "|" in message_received:
            msg, sender_id = message_received.rsplit("|", 1)
        else:
            msg, sender_id = message_received, "u"

        ts = input("Timestamp Value: ").strip()
        hmac_val = input("HMAC Value: ").strip()
        secret_key_seed = input("Enter your Private Key: ").strip()

        if receiver_verify_hmac(msg.encode(), ts, hmac_val, secret_key_seed.encode()):
            pub_key = input("\nEnter the Public Key: ").strip()
            try:
                key_bytes = secret_key_seed.encode()
                if len(key_bytes) < 4:
                    raise ValueError("Invalid private key length.")

                # 1. Decode Base64Url and Un-XOR with private key
                encrypted_public_bytes = base64.urlsafe_b64decode(pub_key)
                decrypted_bytes = bytes(
                    encrypted_public_bytes[i] ^ key_bytes[i % len(key_bytes)]
                    for i in range(len(encrypted_public_bytes))
                )

                # 2. Parse sk, R, C
                sk, R, C = map(int, decrypted_bytes.decode().split("|"))

                # 3. Decrypt and display authentic message (Eq. 12)
                decrypt_message(msg, sk, R, C, secret_key_seed)
            except Exception:
                trigger_decoy(sender_id)
            break
        else:
            attempts += 1
            if attempts >= max_attempts:
                trigger_decoy(sender_id)


if __name__ == "__main__":
    main()
import base64
import hashlib
import hmac
import math
import random
import string
from datetime import datetime
from functools import lru_cache

import numpy as np
import pytz


# --- HMAC & UTC Timestamp Utility ---
def sender_create_hmac(encrypted_message: bytes, private_key: bytes):
    """Generate UTC ISO timestamp and HMAC-SHA256 digest (Eq. 8)."""
    timestamp = datetime.now(pytz.utc).isoformat()
    data_to_authenticate = timestamp.encode() + b"|" + encrypted_message
    mac = hmac.new(private_key, data_to_authenticate, hashlib.sha256).hexdigest()
    return timestamp, mac


# --- Session-Cached Deterministic Tokenization ---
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


def obfuscate(text: str, token_map: dict) -> str:
    """Map each character to its deterministic token (Eq. 5)."""
    return "".join(token_map[c] for c in text)


# --- Optimized Matrix & Key Utilities ---
def single_digit_sum(number: int) -> int:
    """Calculate single-digit reduction v from sk (Eq. 1)."""
    while number > 9:
        number = sum(int(digit) for digit in str(number))
    return number


def simple_xor(data_string: str, key_string: str) -> bytes:
    """Repeating-key XOR cipher to mask public key parameters (Eq. 7)."""
    data_bytes = data_string.encode()
    key_bytes = key_string.encode()
    return bytes(
        data_bytes[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(data_bytes))
    )


def can_form_matrix_excluding_1x1(N: int) -> bool:
    """Check whether N can be factored into R x C with R > 1 and C > 1."""
    for r in range(2, int(math.isqrt(N)) + 1):
        if N % r == 0 and (N // r) > 1:
            return True
    return False


def get_matrix_pair(N: int):
    """Select the most balanced (near-square) factor pair (R, C) (Eq. 3)."""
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
    temp = T[idx:]
    return result, temp


def swap_columns_left_to_right(matrix: np.ndarray) -> np.ndarray:
    """Vectorized left-to-right circular column shift."""
    return np.roll(matrix, 1, axis=1)


def get_strings_by_matrix(matrix: np.ndarray, output_dict: dict) -> str:
    result = []
    for row in matrix:
        for val in row:
            result.append(output_dict[val])
    return "".join(result)


def lcm(a: int, b: int) -> int:
    return abs(a * b) // math.gcd(a, b) if a and b else 0


# --- Main Encryption Process ---
def encrypt_message():
    print("Encryption process starts.")

    while True:
        identity = (
            input(
                "Please mention your identity, for user press 'u' "
                "and for healthcare provider press 'h': "
            )
            .strip()
            .lower()
        )
        if identity in ("u", "h"):
            break
        print("Invalid input. Please enter 'u' or 'h'.")

    while True:
        text = input("Enter the message to send (ASCII, min 12 chars recommended): ")
        t = len(text)
        if not text:
            print("Error: Message cannot be empty.")
            continue
        if not all(c in string.printable for c in text):
            print(
                "Error: Please use standard ASCII characters only "
                "(e.g., 'C' instead of non-ASCII degree symbols)."
            )
            continue
        if not any(
            (t // d) > 5 and can_form_matrix_excluding_1x1(t // d)
            for d in range(1, 10)
        ):
            print(
                f"Error: Message length ({t}) cannot form a valid matrix. "
                "Please add a few more characters."
            )
            continue
        break

    # 1. Validate secret key (sk) for balanced matrix formation
    while True:
        try:
            sk = int(input("\nEnter any positive integer (sk): "))
            v = single_digit_sum(sk)
            if sk > 0 and (t // v) > 5 and can_form_matrix_excluding_1x1(t // v):
                break
        except ValueError:
            pass
        print(
            "This is not a valid key for this message length. "
            "Please try another positive integer."
        )

    # 2. Split payload and apply bounded dynamic matrix permutation
    temp = t % v
    if temp != 0:
        E = text[-temp:]
        T = text[:-temp]
    else:
        E = ""
        T = text
    m = len(T) // v

    output_dict, _ = split_text_to_dict(T, m, v)
    _, (R, C) = get_matrix_pair(m)

    matrix = np.arange(1, R * C + 1).reshape(R, C)

    # Bounded symmetric permutation rounds (Eq. 4)
    cycle = min(lcm(R, C) * 2, 12)
    sk1 = (sk % cycle) + 1

    # Encryption: Transpose -> Circular Column Shift (Left to Right)
    for _ in range(sk1):
        matrix = np.transpose(matrix)
        matrix = swap_columns_left_to_right(matrix)

    R, C = matrix.shape
    EM = get_strings_by_matrix(matrix, output_dict)
    final_encrypted = EM + E

    # 3. Deterministic Token Obfuscation (Eq. 5)
    while True:
        secret_key_seed = input("\nEnter your Private Key (min 4 characters): ").strip()
        if len(secret_key_seed) >= 4:
            break
        print("Error: Private Key must be at least 4 characters long.")

    token_value = len(secret_key_seed)
    token_map, _ = generate_token_map(secret_key_seed, token_value)
    obfuscated_encrypted = obfuscate(final_encrypted, token_map)

    # 4. Masked Public Key via XOR + Base64Url (Eq. 6 & Eq. 7)
    raw_public_data = f"{sk}|{R}|{C}"
    encrypted_public_bytes = simple_xor(raw_public_data, secret_key_seed)
    public_key = base64.urlsafe_b64encode(encrypted_public_bytes).decode()

    # 5. UTC Timestamp & HMAC-SHA256 Seal (Eq. 8 & Eq. 9)
    final_timestamp, hmac_val = sender_create_hmac(
        obfuscated_encrypted.encode(), secret_key_seed.encode()
    )
    final_obfuscated_encrypted = f"{obfuscated_encrypted}|{identity}"

    print(
        "\nEncryption process is completed. "
        "Following are the final values to be used for Decryption process:"
    )
    print(f"Encrypted Message: {final_obfuscated_encrypted}")
    print(f"Timestamp:         {final_timestamp}")
    print(f"HMAC:              {hmac_val}")
    print(f"Public Key:        {public_key}")


def main():
    encrypt_message()


if __name__ == "__main__":
    main()
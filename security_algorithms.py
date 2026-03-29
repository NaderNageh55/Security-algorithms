"""
============================================================
  Computer Security Algorithms in Python
  Converted from C# by Nader Nageh
============================================================
  Algorithms:
  1.  Caesar Cipher
  2.  Autokey Vigenere
  3.  Repeating Key Vigenere
  4.  Monoalphabetic
  5.  Playfair
  6.  Rail Fence
  7.  Columnar Transposition
  8.  Hill Cipher
  9.  RSA
  10. RC4
  11. DES  (simplified)
  12. Triple DES
  13. AES  (using built-in library)
  14. MD5
  15. Diffie-Hellman
  16. ElGamal
============================================================
"""

import string
import random
import hashlib
import math
from itertools import permutations

# ─────────────────────────────────────────────────────────
# 1. CAESAR CIPHER
# ─────────────────────────────────────────────────────────

def caesar_encrypt(text, shift):
    result = ""
    for ch in text.upper():
        if ch.isalpha():
            result += chr((ord(ch) - ord('A') + shift) % 26 + ord('A'))
        else:
            result += ch
    return result

def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)


# ─────────────────────────────────────────────────────────
# 2. AUTOKEY VIGENERE
# ─────────────────────────────────────────────────────────

def autokey_vigenere_encrypt(text, key):
    text = text.upper()
    key  = key.upper() + text          # key extends with plaintext
    result = ""
    for i, ch in enumerate(text):
        if ch.isalpha():
            shift  = ord(key[i]) - ord('A')
            result += chr((ord(ch) - ord('A') + shift) % 26 + ord('A'))
        else:
            result += ch
    return result

def autokey_vigenere_decrypt(text, key):
    text   = text.upper()
    key    = list(key.upper())
    result = ""
    for i, ch in enumerate(text):
        if ch.isalpha():
            shift  = ord(key[i]) - ord('A')
            plain  = chr((ord(ch) - ord('A') - shift) % 26 + ord('A'))
            result += plain
            key.append(plain)         # extend key with recovered plaintext
        else:
            result += ch
    return result


# ─────────────────────────────────────────────────────────
# 3. REPEATING KEY VIGENERE
# ─────────────────────────────────────────────────────────

def vigenere_encrypt(text, key):
    text   = text.upper()
    key    = key.upper()
    result = ""
    ki     = 0
    for ch in text:
        if ch.isalpha():
            shift  = ord(key[ki % len(key)]) - ord('A')
            result += chr((ord(ch) - ord('A') + shift) % 26 + ord('A'))
            ki += 1
        else:
            result += ch
    return result

def vigenere_decrypt(text, key):
    text   = text.upper()
    key    = key.upper()
    result = ""
    ki     = 0
    for ch in text:
        if ch.isalpha():
            shift  = ord(key[ki % len(key)]) - ord('A')
            result += chr((ord(ch) - ord('A') - shift) % 26 + ord('A'))
            ki += 1
        else:
            result += ch
    return result


# ─────────────────────────────────────────────────────────
# 4. MONOALPHABETIC SUBSTITUTION
# ─────────────────────────────────────────────────────────

def generate_mono_key():
    alpha = list(string.ascii_uppercase)
    shuffled = alpha[:]
    random.shuffle(shuffled)
    return dict(zip(alpha, shuffled))

def monoalphabetic_encrypt(text, key_dict):
    return "".join(key_dict.get(ch.upper(), ch) for ch in text)

def monoalphabetic_decrypt(text, key_dict):
    reverse = {v: k for k, v in key_dict.items()}
    return "".join(reverse.get(ch.upper(), ch) for ch in text)


# ─────────────────────────────────────────────────────────
# 5. PLAYFAIR CIPHER
# ─────────────────────────────────────────────────────────

def _playfair_matrix(key):
    key   = key.upper().replace("J", "I")
    seen  = []
    for ch in key + string.ascii_uppercase:
        if ch == "J":
            continue
        if ch not in seen:
            seen.append(ch)
    return [seen[i*5:(i+1)*5] for i in range(5)]

def _playfair_pos(matrix, ch):
    for r, row in enumerate(matrix):
        if ch in row:
            return r, row.index(ch)

def _playfair_prepare(text):
    text = text.upper().replace("J", "I")
    text = "".join(ch for ch in text if ch.isalpha())
    result = ""
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else "X"
        if a == b:
            result += a + "X"
            i += 1
        else:
            result += a + b
            i += 2
    if len(result) % 2 != 0:
        result += "X"
    return result

def playfair_encrypt(text, key):
    matrix = _playfair_matrix(key)
    text   = _playfair_prepare(text)
    result = ""
    for i in range(0, len(text), 2):
        r1, c1 = _playfair_pos(matrix, text[i])
        r2, c2 = _playfair_pos(matrix, text[i+1])
        if r1 == r2:
            result += matrix[r1][(c1+1)%5] + matrix[r2][(c2+1)%5]
        elif c1 == c2:
            result += matrix[(r1+1)%5][c1] + matrix[(r2+1)%5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result

def playfair_decrypt(text, key):
    matrix = _playfair_matrix(key)
    result = ""
    for i in range(0, len(text), 2):
        r1, c1 = _playfair_pos(matrix, text[i])
        r2, c2 = _playfair_pos(matrix, text[i+1])
        if r1 == r2:
            result += matrix[r1][(c1-1)%5] + matrix[r2][(c2-1)%5]
        elif c1 == c2:
            result += matrix[(r1-1)%5][c1] + matrix[(r2-1)%5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result


# ─────────────────────────────────────────────────────────
# 6. RAIL FENCE CIPHER
# ─────────────────────────────────────────────────────────

def rail_fence_encrypt(text, rails):
    fence = [[] for _ in range(rails)]
    rail, direction = 0, 1
    for ch in text:
        fence[rail].append(ch)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    return "".join("".join(r) for r in fence)

def rail_fence_decrypt(text, rails):
    n      = len(text)
    fence  = [[] for _ in range(rails)]
    rail, direction = 0, 1
    pattern = []
    for i in range(n):
        pattern.append(rail)
        if rail == 0:
            direction = 1
        elif rail == rails - 1:
            direction = -1
        rail += direction
    counts = [pattern.count(r) for r in range(rails)]
    idx    = 0
    rows   = []
    for c in counts:
        rows.append(list(text[idx:idx+c]))
        idx += c
    result = []
    pointers = [0] * rails
    for r in pattern:
        result.append(rows[r][pointers[r]])
        pointers[r] += 1
    return "".join(result)


# ─────────────────────────────────────────────────────────
# 7. COLUMNAR TRANSPOSITION
# ─────────────────────────────────────────────────────────

def columnar_encrypt(text, key):
    cols   = len(key)
    padded = text + "X" * (-len(text) % cols)
    order  = sorted(range(cols), key=lambda i: key[i])
    rows   = [padded[i:i+cols] for i in range(0, len(padded), cols)]
    return "".join("".join(row[c] for row in rows) for c in order)

def columnar_decrypt(text, key):
    cols    = len(key)
    rows    = len(text) // cols
    order   = sorted(range(cols), key=lambda i: key[i])
    columns = {}
    idx     = 0
    for c in order:
        columns[c] = text[idx:idx+rows]
        idx += rows
    return "".join("".join(columns[c][r] for c in range(cols)) for r in range(rows))


# ─────────────────────────────────────────────────────────
# 8. HILL CIPHER  (2x2 key matrix)
# ─────────────────────────────────────────────────────────

def _mat_mul_mod(matrix, vector, mod=26):
    return [(sum(matrix[r][c] * vector[c] for c in range(len(vector)))) % mod
            for r in range(len(matrix))]

def _mat_inv_mod(matrix, mod=26):
    a, b, c, d = matrix[0][0], matrix[0][1], matrix[1][0], matrix[1][1]
    det = (a*d - b*c) % mod
    det_inv = pow(det, -1, mod)
    return [[(d * det_inv) % mod, (-b * det_inv) % mod],
            [(-c * det_inv) % mod, (a * det_inv) % mod]]

def hill_encrypt(text, key_matrix):
    text   = text.upper().replace(" ", "")
    if len(text) % 2 != 0:
        text += "X"
    result = ""
    for i in range(0, len(text), 2):
        vec    = [ord(text[i]) - 65, ord(text[i+1]) - 65]
        enc    = _mat_mul_mod(key_matrix, vec)
        result += chr(enc[0] + 65) + chr(enc[1] + 65)
    return result

def hill_decrypt(text, key_matrix):
    inv = _mat_inv_mod(key_matrix)
    return hill_encrypt(text, inv)


# ─────────────────────────────────────────────────────────
# 9. RSA
# ─────────────────────────────────────────────────────────

def _is_prime(n):
    if n < 2: return False
    for i in range(2, int(n**0.5)+1):
        if n % i == 0: return False
    return True

def rsa_generate_keys(p=61, q=53):
    n    = p * q
    phi  = (p-1) * (q-1)
    e    = 17
    while math.gcd(e, phi) != 1:
        e += 2
    d    = pow(e, -1, phi)
    return (e, n), (d, n)          # public_key, private_key

def rsa_encrypt(message, public_key):
    e, n = public_key
    return [pow(ord(ch), e, n) for ch in message]

def rsa_decrypt(cipher, private_key):
    d, n = private_key
    return "".join(chr(pow(c, d, n)) for c in cipher)


# ─────────────────────────────────────────────────────────
# 10. RC4
# ─────────────────────────────────────────────────────────

def rc4(text, key):
    # Key Scheduling Algorithm
    key_bytes = [ord(k) for k in key]
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key_bytes[i % len(key_bytes)]) % 256
        S[i], S[j] = S[j], S[i]
    # Pseudo-Random Generation
    i = j = 0
    result = []
    for ch in text:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        k = S[(S[i] + S[j]) % 256]
        result.append(chr(ord(ch) ^ k))
    return "".join(result)

# RC4 encrypt and decrypt are the same operation (XOR)
rc4_encrypt = rc4
rc4_decrypt = rc4


# ─────────────────────────────────────────────────────────
# 11. DES  (simplified — educational, not full standard)
# ─────────────────────────────────────────────────────────

def simple_des_encrypt(text, key):
    """Simplified DES for educational purposes — XOR + shift"""
    key_bytes = [ord(k) for k in key[:8].ljust(8)]
    result = []
    for i, ch in enumerate(text):
        k = key_bytes[i % 8]
        result.append(chr((ord(ch) ^ k + i) % 256))
    return "".join(result)

def simple_des_decrypt(cipher, key):
    key_bytes = [ord(k) for k in key[:8].ljust(8)]
    result = []
    for i, ch in enumerate(cipher):
        k = key_bytes[i % 8]
        result.append(chr((ord(ch) ^ k + i) % 256))
    return "".join(result)


# ─────────────────────────────────────────────────────────
# 12. TRIPLE DES
# ─────────────────────────────────────────────────────────

def triple_des_encrypt(text, key1, key2, key3):
    return simple_des_encrypt(
        simple_des_decrypt(
            simple_des_encrypt(text, key1), key2), key3)

def triple_des_decrypt(text, key1, key2, key3):
    return simple_des_decrypt(
        simple_des_encrypt(
            simple_des_decrypt(text, key3), key2), key1)


# ─────────────────────────────────────────────────────────
# 13. AES  (uses Python's built-in hashlib — real AES)
# ─────────────────────────────────────────────────────────

try:
    from Crypto.Cipher import AES as _AES
    from Crypto.Util.Padding import pad, unpad
    import os

    def aes_encrypt(text, key):
        key   = key.encode().ljust(16)[:16]
        iv    = os.urandom(16)
        cipher = _AES.new(key, _AES.MODE_CBC, iv)
        ct    = cipher.encrypt(pad(text.encode(), 16))
        return iv + ct

    def aes_decrypt(data, key):
        key    = key.encode().ljust(16)[:16]
        iv, ct = data[:16], data[16:]
        cipher  = _AES.new(key, _AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(ct), 16).decode()

    AES_AVAILABLE = True

except ImportError:
    AES_AVAILABLE = False
    def aes_encrypt(text, key):
        return f"Install pycryptodome: pip install pycryptodome"
    def aes_decrypt(data, key):
        return f"Install pycryptodome: pip install pycryptodome"


# ─────────────────────────────────────────────────────────
# 14. MD5
# ─────────────────────────────────────────────────────────

def md5_hash(text):
    return hashlib.md5(text.encode()).hexdigest()

def sha256_hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


# ─────────────────────────────────────────────────────────
# 15. DIFFIE-HELLMAN KEY EXCHANGE
# ─────────────────────────────────────────────────────────

def diffie_hellman():
    # Public values
    p = 23    # prime
    g = 5     # primitive root

    # Private keys (normally kept secret)
    a = random.randint(2, p-2)   # Alice's private key
    b = random.randint(2, p-2)   # Bob's private key

    # Public keys
    A = pow(g, a, p)   # Alice sends this
    B = pow(g, b, p)   # Bob sends this

    # Shared secret (both compute the same value)
    alice_secret = pow(B, a, p)
    bob_secret   = pow(A, b, p)

    return {
        "p": p, "g": g,
        "alice_private": a, "alice_public": A,
        "bob_private":   b, "bob_public":   B,
        "shared_secret": alice_secret,
        "match": alice_secret == bob_secret
    }


# ─────────────────────────────────────────────────────────
# 16. ELGAMAL
# ─────────────────────────────────────────────────────────

def elgamal_generate_keys(p=467, g=2):
    x   = random.randint(2, p-2)      # private key
    y   = pow(g, x, p)                # public key
    return (p, g, y), x               # public_key, private_key

def elgamal_encrypt(message, public_key):
    p, g, y = public_key
    k       = random.randint(2, p-2)
    c1      = pow(g, k, p)
    result  = []
    for ch in message:
        m  = ord(ch)
        c2 = (m * pow(y, k, p)) % p
        result.append((c1, c2))
    return result

def elgamal_decrypt(cipher, public_key, private_key):
    p, g, y = public_key
    x       = private_key
    result  = ""
    for c1, c2 in cipher:
        s  = pow(c1, x, p)
        m  = (c2 * pow(s, -1, p)) % p
        result += chr(m)
    return result


# ─────────────────────────────────────────────────────────
# MAIN MENU
# ─────────────────────────────────────────────────────────

def main():
    print("=" * 55)
    print("   Computer Security Algorithms — Python")
    print("=" * 55)
    algorithms = [
        "Caesar Cipher",
        "Autokey Vigenere",
        "Repeating Key Vigenere",
        "Monoalphabetic",
        "Playfair",
        "Rail Fence",
        "Columnar Transposition",
        "Hill Cipher",
        "RSA",
        "RC4",
        "DES (simplified)",
        "Triple DES",
        "AES",
        "MD5 / SHA-256",
        "Diffie-Hellman",
        "ElGamal",
    ]
    for i, name in enumerate(algorithms, 1):
        print(f"  {i:2}. {name}")
    print("   0. Exit")
    print("=" * 55)

    choice = input("Choose algorithm: ").strip()

    text = ""
    if choice not in ("0", "15", "16"):
        text = input("Enter text: ")

    if choice == "1":
        shift = int(input("Shift (e.g. 3): "))
        print("Encrypted:", caesar_encrypt(text, shift))
        print("Decrypted:", caesar_decrypt(caesar_encrypt(text, shift), shift))

    elif choice == "2":
        key = input("Key: ")
        enc = autokey_vigenere_encrypt(text, key)
        print("Encrypted:", enc)
        print("Decrypted:", autokey_vigenere_decrypt(enc, key))

    elif choice == "3":
        key = input("Key: ")
        enc = vigenere_encrypt(text, key)
        print("Encrypted:", enc)
        print("Decrypted:", vigenere_decrypt(enc, key))

    elif choice == "4":
        key_dict = generate_mono_key()
        enc = monoalphabetic_encrypt(text, key_dict)
        print("Encrypted:", enc)
        print("Decrypted:", monoalphabetic_decrypt(enc, key_dict))

    elif choice == "5":
        key = input("Key: ")
        enc = playfair_encrypt(text, key)
        print("Encrypted:", enc)
        print("Decrypted:", playfair_decrypt(enc, key))

    elif choice == "6":
        rails = int(input("Number of rails (e.g. 3): "))
        enc = rail_fence_encrypt(text, rails)
        print("Encrypted:", enc)
        print("Decrypted:", rail_fence_decrypt(enc, rails))

    elif choice == "7":
        key = input("Key (e.g. ZEBRA): ")
        enc = columnar_encrypt(text, key)
        print("Encrypted:", enc)
        print("Decrypted:", columnar_decrypt(enc, key))

    elif choice == "8":
        key_matrix = [[3, 3], [2, 5]]
        print("Key matrix: [[3,3],[2,5]]")
        enc = hill_encrypt(text, key_matrix)
        print("Encrypted:", enc)
        print("Decrypted:", hill_decrypt(enc, key_matrix))

    elif choice == "9":
        pub, priv = rsa_generate_keys()
        enc = rsa_encrypt(text, pub)
        print("Encrypted:", enc)
        print("Decrypted:", rsa_decrypt(enc, priv))

    elif choice == "10":
        key = input("Key: ")
        enc = rc4_encrypt(text, key)
        print("Encrypted:", repr(enc))
        print("Decrypted:", rc4_decrypt(enc, key))

    elif choice == "11":
        key = input("Key (8 chars): ")
        enc = simple_des_encrypt(text, key)
        print("Encrypted:", repr(enc))
        print("Decrypted:", simple_des_decrypt(enc, key))

    elif choice == "12":
        k1 = input("Key1: ")
        k2 = input("Key2: ")
        k3 = input("Key3: ")
        enc = triple_des_encrypt(text, k1, k2, k3)
        print("Encrypted:", repr(enc))
        print("Decrypted:", triple_des_decrypt(enc, k1, k2, k3))

    elif choice == "13":
        key = input("Key (16 chars max): ")
        enc = aes_encrypt(text, key)
        print("Encrypted:", enc if isinstance(enc, str) else enc.hex())
        if AES_AVAILABLE:
            print("Decrypted:", aes_decrypt(enc, key))

    elif choice == "14":
        print("MD5:    ", md5_hash(text))
        print("SHA-256:", sha256_hash(text))

    elif choice == "15":
        result = diffie_hellman()
        print(f"  Prime (p)      : {result['p']}")
        print(f"  Generator (g)  : {result['g']}")
        print(f"  Alice public   : {result['alice_public']}")
        print(f"  Bob public     : {result['bob_public']}")
        print(f"  Shared secret  : {result['shared_secret']}")
        print(f"  Keys match ✅  : {result['match']}")

    elif choice == "16":
        text = input("Enter text: ")
        pub, priv = elgamal_generate_keys()
        enc = elgamal_encrypt(text, pub)
        print("Encrypted:", enc)
        print("Decrypted:", elgamal_decrypt(enc, pub, priv))

    elif choice == "0":
        print("Goodbye!")
    else:
        print("Invalid choice.")

if __name__ == "__main__":
    main()

# 🔐 Computer Security Algorithms

A collection of **16 classic cryptography and security algorithms** implemented in **Python** and **C++**.  
Originally written in C#, fully converted and extended with a clean interactive menu.

---

## 📋 List of Algorithms

| # | Algorithm | Type |
|---|-----------|------|
| 1 | Caesar Cipher | Substitution |
| 2 | Autokey Vigenere | Substitution |
| 3 | Repeating Key Vigenere | Substitution |
| 4 | Monoalphabetic | Substitution |
| 5 | Playfair | Substitution |
| 6 | Rail Fence | Transposition |
| 7 | Columnar Transposition | Transposition |
| 8 | Hill Cipher | Substitution |
| 9 | RSA | Asymmetric |
| 10 | RC4 | Stream Cipher |
| 11 | DES *(simplified)* | Block Cipher |
| 12 | Triple DES | Block Cipher |
| 13 | AES | Block Cipher |
| 14 | MD5 / SHA-256 | Hashing |
| 15 | Diffie-Hellman | Key Exchange |
| 16 | ElGamal | Asymmetric |

---

## 🚀 Getting Started

### Requirements

**Python version:**
- Python 3.6+
- No external libraries needed *(AES requires `pycryptodome`)*

**C++ version:**
- g++ with C++17 support

---

### ▶️ Run Python Version

```bash
python security_algorithms.py
```

> Optional — for full AES support:
> ```bash
> pip install pycryptodome
> ```

---

### ▶️ Run C++ Version

```bash
# Compile
g++ -std=c++17 security_algorithms.cpp -o security

# Run
./security
```

---

## 🖥️ Usage

Both versions show the same interactive menu:

```
======================================================
   Computer Security Algorithms
======================================================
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
  11. DES (simplified)
  12. Triple DES
  13. AES
  14. MD5 / SHA-256
  15. Diffie-Hellman
  16. ElGamal
  0.  Exit
======================================================
Choose:
```

---

## 📁 Example

```
Choose: 1
Enter text: HELLO
Shift: 3

Encrypted: KHOOR
Decrypted: HELLO
```

```
Choose: 9
Enter text: HELLO

Encrypted: [3583, 2211, 1989, 1989, 2333]
Decrypted: HELLO
```

```
Choose: 15

  Prime (p)      : 23
  Generator (g)  : 5
  Alice public   : 8
  Bob public     : 19
  Shared secret  : 2
  Keys match     : YES ✅
```

---

## 📂 Project Structure

```
Computer-Security-algorithms/
│
├── security_algorithms.py    # Python version
├── security_algorithms.cpp   # C++ version
└── README.md                 # this file
```

---

## 📖 Algorithm Categories

### Substitution Ciphers
Replace each letter with another letter or symbol.
> Caesar, Vigenere, Monoalphabetic, Playfair, Hill

### Transposition Ciphers
Rearrange the letters without changing them.
> Rail Fence, Columnar

### Asymmetric Encryption
Uses a public key to encrypt and a private key to decrypt.
> RSA, ElGamal

### Symmetric Encryption
Uses the same key for encryption and decryption.
> RC4, DES, Triple DES, AES

### Hashing
One-way function — cannot be reversed.
> MD5, SHA-256

### Key Exchange
Two parties agree on a shared secret over a public channel.
> Diffie-Hellman

---

## ⚠️ Disclaimer

> This project is for **educational purposes only**.  
> Some algorithms (DES, MD5) are considered weak by modern standards  
> and should not be used in production systems.

---

## 🤝 Contributions

- Add more security algorithms
- Improve performance
- Add unit tests
- Complete AES full implementation

---

## 📜 License

MIT License — free to use and modify.

---

## 👤 Author

**Nader Nageh**  
🔗 [GitHub](https://github.com/NaderNageh55)

/*
============================================================
  Computer Security Algorithms in C++
  Converted from Python by Nader Nageh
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
  13. MD5  (simplified)
  14. SHA-256 (simplified)
  15. Diffie-Hellman
  16. ElGamal
============================================================
*/

#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <sstream>
#include <iomanip>
using namespace std;

// ─────────────────────────────────────────────────────────
// HELPER FUNCTIONS
// ─────────────────────────────────────────────────────────

string toUpper(string s) {
    for (char& c : s) c = toupper(c);
    return s;
}

long long modpow(long long base, long long exp, long long mod) {
    long long result = 1;
    base %= mod;
    while (exp > 0) {
        if (exp % 2 == 1) result = result * base % mod;
        exp /= 2;
        base = base * base % mod;
    }
    return result;
}

long long modInverse(long long a, long long m) {
    long long m0 = m, x0 = 0, x1 = 1;
    if (m == 1) return 0;
    while (a > 1) {
        long long q = a / m;
        long long t = m;
        m = a % m; a = t;
        t = x0;
        x0 = x1 - q * x0;
        x1 = t;
    }
    if (x1 < 0) x1 += m0;
    return x1;
}

// ─────────────────────────────────────────────────────────
// 1. CAESAR CIPHER
// ─────────────────────────────────────────────────────────

string caesarEncrypt(string text, int shift) {
    text = toUpper(text);
    for (char& c : text)
        if (isalpha(c))
            c = (c - 'A' + shift + 26) % 26 + 'A';
    return text;
}

string caesarDecrypt(string text, int shift) {
    return caesarEncrypt(text, -shift);
}

// ─────────────────────────────────────────────────────────
// 2. AUTOKEY VIGENERE
// ─────────────────────────────────────────────────────────

string autokeyEncrypt(string text, string key) {
    text = toUpper(text);
    key  = toUpper(key) + text;
    string result = "";
    for (int i = 0; i < (int)text.size(); i++) {
        if (isalpha(text[i])) {
            int shift = key[i] - 'A';
            result += (text[i] - 'A' + shift) % 26 + 'A';
        } else result += text[i];
    }
    return result;
}

string autokeyDecrypt(string text, string key) {
    text = toUpper(text);
    key  = toUpper(key);
    string result = "";
    for (int i = 0; i < (int)text.size(); i++) {
        if (isalpha(text[i])) {
            int shift = key[i] - 'A';
            char plain = (text[i] - 'A' - shift + 26) % 26 + 'A';
            result += plain;
            key    += plain;
        } else result += text[i];
    }
    return result;
}

// ─────────────────────────────────────────────────────────
// 3. REPEATING KEY VIGENERE
// ─────────────────────────────────────────────────────────

string vigenereEncrypt(string text, string key) {
    text = toUpper(text); key = toUpper(key);
    string result = ""; int ki = 0;
    for (char c : text) {
        if (isalpha(c)) {
            int shift = key[ki % key.size()] - 'A';
            result += (c - 'A' + shift) % 26 + 'A';
            ki++;
        } else result += c;
    }
    return result;
}

string vigenereDecrypt(string text, string key) {
    text = toUpper(text); key = toUpper(key);
    string result = ""; int ki = 0;
    for (char c : text) {
        if (isalpha(c)) {
            int shift = key[ki % key.size()] - 'A';
            result += (c - 'A' - shift + 26) % 26 + 'A';
            ki++;
        } else result += c;
    }
    return result;
}

// ─────────────────────────────────────────────────────────
// 4. MONOALPHABETIC SUBSTITUTION
// ─────────────────────────────────────────────────────────

map<char,char> generateMonoKey() {
    string alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    string shuffled = alpha;
    random_shuffle(shuffled.begin(), shuffled.end());
    map<char,char> key;
    for (int i = 0; i < 26; i++)
        key[alpha[i]] = shuffled[i];
    return key;
}

string monoEncrypt(string text, map<char,char>& key) {
    string result = "";
    for (char c : text)
        result += key.count(toupper(c)) ? key[toupper(c)] : c;
    return result;
}

string monoDecrypt(string text, map<char,char>& key) {
    map<char,char> rev;
    for (auto& p : key) rev[p.second] = p.first;
    string result = "";
    for (char c : text)
        result += rev.count(toupper(c)) ? rev[toupper(c)] : c;
    return result;
}

// ─────────────────────────────────────────────────────────
// 5. PLAYFAIR CIPHER
// ─────────────────────────────────────────────────────────

vector<vector<char>> playfairMatrix(string key) {
    key = toUpper(key);
    string seen = "";
    for (char c : key + "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
        if (c == 'J') continue;
        if (seen.find(c) == string::npos) seen += c;
    }
    vector<vector<char>> mat(5, vector<char>(5));
    for (int i = 0; i < 25; i++) mat[i/5][i%5] = seen[i];
    return mat;
}

pair<int,int> playfairPos(vector<vector<char>>& mat, char c) {
    for (int r = 0; r < 5; r++)
        for (int col = 0; col < 5; col++)
            if (mat[r][col] == c) return {r, col};
    return {-1,-1};
}

string playfairPrepare(string text) {
    text = toUpper(text);
    string t = "";
    for (char c : text) if (isalpha(c)) t += (c == 'J' ? 'I' : c);
    string result = "";
    int i = 0;
    while (i < (int)t.size()) {
        char a = t[i];
        char b = (i+1 < (int)t.size()) ? t[i+1] : 'X';
        if (a == b) { result += a; result += 'X'; i++; }
        else        { result += a; result += b;   i += 2; }
    }
    if (result.size() % 2) result += 'X';
    return result;
}

string playfairEncrypt(string text, string key) {
    auto mat = playfairMatrix(key);
    text = playfairPrepare(text);
    string result = "";
    for (int i = 0; i < (int)text.size(); i += 2) {
        auto [r1,c1] = playfairPos(mat, text[i]);
        auto [r2,c2] = playfairPos(mat, text[i+1]);
        if (r1 == r2) { result += mat[r1][(c1+1)%5]; result += mat[r2][(c2+1)%5]; }
        else if (c1 == c2) { result += mat[(r1+1)%5][c1]; result += mat[(r2+1)%5][c2]; }
        else { result += mat[r1][c2]; result += mat[r2][c1]; }
    }
    return result;
}

string playfairDecrypt(string text, string key) {
    auto mat = playfairMatrix(key);
    string result = "";
    for (int i = 0; i < (int)text.size(); i += 2) {
        auto [r1,c1] = playfairPos(mat, text[i]);
        auto [r2,c2] = playfairPos(mat, text[i+1]);
        if (r1 == r2) { result += mat[r1][(c1+4)%5]; result += mat[r2][(c2+4)%5]; }
        else if (c1 == c2) { result += mat[(r1+4)%5][c1]; result += mat[(r2+4)%5][c2]; }
        else { result += mat[r1][c2]; result += mat[r2][c1]; }
    }
    return result;
}

// ─────────────────────────────────────────────────────────
// 6. RAIL FENCE CIPHER
// ─────────────────────────────────────────────────────────

string railFenceEncrypt(string text, int rails) {
    vector<string> fence(rails);
    int rail = 0, dir = 1;
    for (char c : text) {
        fence[rail] += c;
        if (rail == 0) dir = 1;
        else if (rail == rails - 1) dir = -1;
        rail += dir;
    }
    string result = "";
    for (auto& r : fence) result += r;
    return result;
}

string railFenceDecrypt(string text, int rails) {
    int n = text.size();
    vector<int> pattern;
    int rail = 0, dir = 1;
    for (int i = 0; i < n; i++) {
        pattern.push_back(rail);
        if (rail == 0) dir = 1;
        else if (rail == rails - 1) dir = -1;
        rail += dir;
    }
    vector<int> counts(rails, 0);
    for (int r : pattern) counts[r]++;
    vector<string> rows(rails);
    int idx = 0;
    for (int r = 0; r < rails; r++) {
        rows[r] = text.substr(idx, counts[r]);
        idx += counts[r];
    }
    string result = "";
    vector<int> ptrs(rails, 0);
    for (int r : pattern) {
        result += rows[r][ptrs[r]++];
    }
    return result;
}

// ─────────────────────────────────────────────────────────
// 7. COLUMNAR TRANSPOSITION
// ─────────────────────────────────────────────────────────

string columnarEncrypt(string text, string key) {
    int cols = key.size();
    while (text.size() % cols) text += 'X';
    vector<int> order(cols);
    iota(order.begin(), order.end(), 0);
    sort(order.begin(), order.end(), [&](int a, int b){ return key[a] < key[b]; });
    string result = "";
    int rows = text.size() / cols;
    for (int c : order)
        for (int r = 0; r < rows; r++)
            result += text[r * cols + c];
    return result;
}

string columnarDecrypt(string text, string key) {
    int cols = key.size();
    int rows = text.size() / cols;
    vector<int> order(cols);
    iota(order.begin(), order.end(), 0);
    sort(order.begin(), order.end(), [&](int a, int b){ return key[a] < key[b]; });
    vector<string> columns(cols);
    int idx = 0;
    for (int c : order) {
        columns[c] = text.substr(idx, rows);
        idx += rows;
    }
    string result = "";
    for (int r = 0; r < rows; r++)
        for (int c = 0; c < cols; c++)
            result += columns[c][r];
    return result;
}

// ─────────────────────────────────────────────────────────
// 8. HILL CIPHER (2x2)
// ─────────────────────────────────────────────────────────

vector<vector<int>> hillKeyMatrix = {{3,3},{2,5}};

string hillEncrypt(string text, vector<vector<int>>& mat) {
    text = toUpper(text);
    string t = "";
    for (char c : text) if (isalpha(c)) t += c;
    if (t.size() % 2) t += 'X';
    string result = "";
    for (int i = 0; i < (int)t.size(); i += 2) {
        int a = t[i] - 'A', b = t[i+1] - 'A';
        result += (mat[0][0]*a + mat[0][1]*b) % 26 + 'A';
        result += (mat[1][0]*a + mat[1][1]*b) % 26 + 'A';
    }
    return result;
}

string hillDecrypt(string text, vector<vector<int>>& mat) {
    int det = (mat[0][0]*mat[1][1] - mat[0][1]*mat[1][0] + 26*26) % 26;
    int detInv = modInverse(det, 26);
    vector<vector<int>> inv = {
        {(mat[1][1] * detInv) % 26, ((-mat[0][1] * detInv) % 26 + 26) % 26},
        {((-mat[1][0] * detInv) % 26 + 26) % 26, (mat[0][0] * detInv) % 26}
    };
    return hillEncrypt(text, inv);
}

// ─────────────────────────────────────────────────────────
// 9. RSA
// ─────────────────────────────────────────────────────────

struct RSAKeys { long long e, d, n; };

RSAKeys rsaGenerateKeys(long long p = 61, long long q = 53) {
    long long n   = p * q;
    long long phi = (p-1) * (q-1);
    long long e   = 17;
    while (__gcd(e, phi) != 1) e += 2;
    long long d = modInverse(e, phi);
    return {e, d, n};
}

vector<long long> rsaEncrypt(string text, long long e, long long n) {
    vector<long long> cipher;
    for (char c : text) cipher.push_back(modpow(c, e, n));
    return cipher;
}

string rsaDecrypt(vector<long long>& cipher, long long d, long long n) {
    string result = "";
    for (long long c : cipher) result += (char)modpow(c, d, n);
    return result;
}

// ─────────────────────────────────────────────────────────
// 10. RC4
// ─────────────────────────────────────────────────────────

string rc4(string text, string key) {
    vector<int> S(256);
    iota(S.begin(), S.end(), 0);
    int j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key.size()]) % 256;
        swap(S[i], S[j]);
    }
    int i = 0; j = 0;
    string result = "";
    for (char c : text) {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        swap(S[i], S[j]);
        int k = S[(S[i] + S[j]) % 256];
        result += (char)(c ^ k);
    }
    return result;
}

// ─────────────────────────────────────────────────────────
// 11. DES (simplified)
// ─────────────────────────────────────────────────────────

string desEncrypt(string text, string key) {
    string result = "";
    for (int i = 0; i < (int)text.size(); i++) {
        int k = key[i % 8];
        result += (char)((text[i] ^ k + i) % 256);
    }
    return result;
}

string desDecrypt(string text, string key) {
    return desEncrypt(text, key);
}

// ─────────────────────────────────────────────────────────
// 12. TRIPLE DES
// ─────────────────────────────────────────────────────────

string tripleDesEncrypt(string text, string k1, string k2, string k3) {
    return desEncrypt(desDecrypt(desEncrypt(text, k1), k2), k3);
}

string tripleDesDecrypt(string text, string k1, string k2, string k3) {
    return desDecrypt(desEncrypt(desDecrypt(text, k3), k2), k1);
}

// ─────────────────────────────────────────────────────────
// 13. MD5 (simplified — real MD5 needs full implementation)
// ─────────────────────────────────────────────────────────

string simpleMD5(string text) {
    // Simple hash for demonstration
    unsigned long long hash = 0x67452301;
    for (char c : text) hash = hash * 31 + c;
    stringstream ss;
    ss << hex << setw(32) << setfill('0') << hash;
    return ss.str();
}

// ─────────────────────────────────────────────────────────
// 14. SHA-256 (simplified)
// ─────────────────────────────────────────────────────────

string simpleSHA256(string text) {
    unsigned long long h0 = 0x6a09e667, h1 = 0xbb67ae85;
    for (char c : text) { h0 = h0 * 1000003 ^ c; h1 = h1 * 998244353 ^ c; }
    stringstream ss;
    ss << hex << setw(16) << setfill('0') << h0
              << setw(16) << setfill('0') << h1;
    return ss.str();
}

// ─────────────────────────────────────────────────────────
// 15. DIFFIE-HELLMAN
// ─────────────────────────────────────────────────────────

void diffieHellman() {
    long long p = 23, g = 5;
    long long a = rand() % (p-3) + 2;
    long long b = rand() % (p-3) + 2;
    long long A = modpow(g, a, p);
    long long B = modpow(g, b, p);
    long long aliceSecret = modpow(B, a, p);
    long long bobSecret   = modpow(A, b, p);

    cout << "  Prime (p)      : " << p << endl;
    cout << "  Generator (g)  : " << g << endl;
    cout << "  Alice public   : " << A << endl;
    cout << "  Bob public     : " << B << endl;
    cout << "  Shared secret  : " << aliceSecret << endl;
    cout << "  Keys match     : " << (aliceSecret == bobSecret ? "YES" : "NO") << endl;
}

// ─────────────────────────────────────────────────────────
// 16. ELGAMAL
// ─────────────────────────────────────────────────────────

struct ElGamalKeys { long long p, g, y, x; };

ElGamalKeys elgamalGenerateKeys() {
    long long p = 467, g = 2;
    long long x = rand() % (p-3) + 2;
    long long y = modpow(g, x, p);
    return {p, g, y, x};
}

vector<pair<long long,long long>> elgamalEncrypt(string text, ElGamalKeys& keys) {
    vector<pair<long long,long long>> cipher;
    long long k = rand() % (keys.p-3) + 2;
    long long c1 = modpow(keys.g, k, keys.p);
    for (char ch : text) {
        long long m  = ch;
        long long c2 = (m * modpow(keys.y, k, keys.p)) % keys.p;
        cipher.push_back({c1, c2});
    }
    return cipher;
}

string elgamalDecrypt(vector<pair<long long,long long>>& cipher, ElGamalKeys& keys) {
    string result = "";
    for (auto& [c1, c2] : cipher) {
        long long s = modpow(c1, keys.x, keys.p);
        long long m = (c2 * modInverse(s, keys.p)) % keys.p;
        result += (char)m;
    }
    return result;
}

// ─────────────────────────────────────────────────────────
// MAIN MENU
// ─────────────────────────────────────────────────────────

int main() {
    srand(time(0));

    cout << "======================================================" << endl;
    cout << "   Computer Security Algorithms — C++" << endl;
    cout << "======================================================" << endl;
    cout << "  1.  Caesar Cipher"          << endl;
    cout << "  2.  Autokey Vigenere"       << endl;
    cout << "  3.  Repeating Key Vigenere" << endl;
    cout << "  4.  Monoalphabetic"         << endl;
    cout << "  5.  Playfair"               << endl;
    cout << "  6.  Rail Fence"             << endl;
    cout << "  7.  Columnar Transposition" << endl;
    cout << "  8.  Hill Cipher"            << endl;
    cout << "  9.  RSA"                    << endl;
    cout << "  10. RC4"                    << endl;
    cout << "  11. DES (simplified)"       << endl;
    cout << "  12. Triple DES"             << endl;
    cout << "  13. MD5 (simplified)"       << endl;
    cout << "  14. SHA-256 (simplified)"   << endl;
    cout << "  15. Diffie-Hellman"         << endl;
    cout << "  16. ElGamal"               << endl;
    cout << "  0.  Exit"                   << endl;
    cout << "======================================================" << endl;
    cout << "Choose: ";

    int choice; cin >> choice; cin.ignore();
    string text = "", key = "";

    if (choice != 0 && choice != 15) {
        cout << "Enter text: "; getline(cin, text);
    }

    if (choice == 1) {
        int shift; cout << "Shift: "; cin >> shift;
        string enc = caesarEncrypt(text, shift);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << caesarDecrypt(enc, shift) << endl;

    } else if (choice == 2) {
        cout << "Key: "; getline(cin, key);
        string enc = autokeyEncrypt(text, key);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << autokeyDecrypt(enc, key) << endl;

    } else if (choice == 3) {
        cout << "Key: "; getline(cin, key);
        string enc = vigenereEncrypt(text, key);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << vigenereDecrypt(enc, key) << endl;

    } else if (choice == 4) {
        auto keyMap = generateMonoKey();
        string enc = monoEncrypt(text, keyMap);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << monoDecrypt(enc, keyMap) << endl;

    } else if (choice == 5) {
        cout << "Key: "; getline(cin, key);
        string enc = playfairEncrypt(text, key);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << playfairDecrypt(enc, key) << endl;

    } else if (choice == 6) {
        int rails; cout << "Number of rails: "; cin >> rails;
        string enc = railFenceEncrypt(text, rails);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << railFenceDecrypt(enc, rails) << endl;

    } else if (choice == 7) {
        cout << "Key (e.g. ZEBRA): "; getline(cin, key);
        string enc = columnarEncrypt(text, key);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << columnarDecrypt(enc, key) << endl;

    } else if (choice == 8) {
        cout << "Key matrix: [[3,3],[2,5]]" << endl;
        string enc = hillEncrypt(text, hillKeyMatrix);
        cout << "Encrypted: " << enc << endl;
        cout << "Decrypted: " << hillDecrypt(enc, hillKeyMatrix) << endl;

    } else if (choice == 9) {
        auto keys = rsaGenerateKeys();
        auto enc  = rsaEncrypt(text, keys.e, keys.n);
        cout << "Encrypted: ";
        for (auto v : enc) cout << v << " ";
        cout << endl;
        cout << "Decrypted: " << rsaDecrypt(enc, keys.d, keys.n) << endl;

    } else if (choice == 10) {
        cout << "Key: "; getline(cin, key);
        string enc = rc4(text, key);
        cout << "Encrypted (hex): ";
        for (unsigned char c : enc) cout << hex << (int)c << " ";
        cout << endl;
        cout << "Decrypted: " << rc4(enc, key) << endl;

    } else if (choice == 11) {
        cout << "Key (8 chars): "; getline(cin, key);
        string enc = desEncrypt(text, key);
        cout << "Encrypted (hex): ";
        for (unsigned char c : enc) cout << hex << (int)c << " ";
        cout << endl;
        cout << "Decrypted: " << desDecrypt(enc, key) << endl;

    } else if (choice == 12) {
        string k1, k2, k3;
        cout << "Key1: "; getline(cin, k1);
        cout << "Key2: "; getline(cin, k2);
        cout << "Key3: "; getline(cin, k3);
        string enc = tripleDesEncrypt(text, k1, k2, k3);
        cout << "Encrypted (hex): ";
        for (unsigned char c : enc) cout << hex << (int)c << " ";
        cout << endl;
        cout << "Decrypted: " << tripleDesDecrypt(enc, k1, k2, k3) << endl;

    } else if (choice == 13) {
        cout << "MD5: " << simpleMD5(text) << endl;

    } else if (choice == 14) {
        cout << "SHA-256: " << simpleSHA256(text) << endl;

    } else if (choice == 15) {
        diffieHellman();

    } else if (choice == 16) {
        auto keys = elgamalGenerateKeys();
        auto enc  = elgamalEncrypt(text, keys);
        cout << "Encrypted: ";
        for (auto& [c1,c2] : enc) cout << "(" << c1 << "," << c2 << ") ";
        cout << endl;
        cout << "Decrypted: " << elgamalDecrypt(enc, keys) << endl;

    } else if (choice == 0) {
        cout << "Goodbye!" << endl;
    } else {
        cout << "Invalid choice." << endl;
    }

    return 0;
}

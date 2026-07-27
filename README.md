# 🔐 CryptoCustody: Secure Digital Evidence Signing System

CryptoCustody is an open-source cryptographic tool that leverages Public Key Infrastructure (PKI) to solve real-world security challenges. It provides authentication, data integrity, and confidentiality using digital signatures, X.509 certificates, and hybrid encryption.

## 🌟 Features
- **PKI & Certificate Management:** RSA-2048/4096 key generation and X.509 certificate issuance.
- **Digital Signatures:** SHA-256 hashing and RSA signing for non-repudiation and integrity.
- **Hybrid Encryption:** AES-256-GCM for data confidentiality + RSA-OAEP for secure key exchange.
- **Secure Key Storage:** Password-protected PKCS#12 keystores and HSM simulation.
- **Attack Mitigation:** Prevents MITM, replay attacks (via nonces/timestamps), and supports Certificate Revocation Lists (CRL).
- **Forward Secrecy:** Ephemeral key exchange for secure sessions.

## 🛠️ Tech Stack
- **Backend:** Python 3.10+, Flask
- **Cryptography:** `cryptography` library (Python)
- **Frontend:** HTML5, CSS3, Bootstrap 5
- **Testing:** `pytest`

## 🚀 Installation & Setup

### Prerequisites
- Python 3.10 or higher
- Git

### Steps
1. Clone the repository:
   ```bash
   git clone https://github.com/YOUR_USERNAME/cryptocustody.git
   cd cryptocustody
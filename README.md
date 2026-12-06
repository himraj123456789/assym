# Asymmetric File Crypto Lab

Hybrid file encryption using:
- RSA-3072 or RSA-4096 with OAEP-SHA256 to wrap a random AES key
- AES-256-GCM to encrypt and authenticate the file contents
- Optional passphrase protection for the RSA private-key PEM

## Run on Windows
```bash
py -m venv venv
venv\Scripts\activate
py -m pip install -r requirements.txt
py -m streamlit run app.py
```

## Workflow
1. Generate RSA public/private keys.
2. Give the sender the recipient's public key.
3. Sender uploads public key and file, then encrypts and downloads `.afce`.
4. Recipient uploads `.afce` and matching private key, enters private-key passphrase if configured, and decrypts.

## Security notes
- RSA is not used to encrypt the whole file. It encrypts (wraps) a random AES-256 key.
- The file contents are encrypted using AES-256-GCM.
- Keep the private key and passphrase secret; share only the public key.
- Anyone with the public key can encrypt to its owner. This app does not authenticate who sent a file.
- This educational implementation is not independently audited. Streamlit keeps full uploaded/downloaded file data in memory, so large-file production use needs a streaming architecture and security review.

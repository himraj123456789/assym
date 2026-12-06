import streamlit as st
import json
import os
import io
import struct
import base64
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"AFCE1"
MAX_HEADER = 2 * 1024 * 1024
MAX_FILE_SIZE = 1024 * 1024 * 1024  # UI-level guard: 1 GiB
AES_KEY_LEN = 32
NONCE_LEN = 12

st.set_page_config(page_title="Asymmetric File Crypto Lab", page_icon="🔐", layout="wide")

st.markdown("""
<style>
.block-container{max-width:1150px;padding-top:1.4rem;padding-bottom:2rem}
.hero{padding:1.3rem;border:1px solid rgba(128,128,128,.25);border-radius:18px;
background:linear-gradient(120deg,rgba(65,110,210,.13),rgba(20,160,130,.08))}
.hero h1{margin:0 0 .4rem;font-size:clamp(1.6rem,4vw,2.4rem)}
.hero p{margin:0;opacity:.82}
.stButton button,.stDownloadButton button{width:100%;min-height:2.7rem;border-radius:10px}
[data-testid="stMetric"]{border:1px solid rgba(128,128,128,.2);padding:12px;border-radius:12px}
@media(max-width:700px){.block-container{padding-left:1rem;padding-right:1rem}}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="hero">
<h1>🔐 Asymmetric File Encryption Lab</h1>
<p>RSA-3072 / RSA-4096 + AES-256-GCM · Public-key encryption · Private-key decryption</p>
</div>
""", unsafe_allow_html=True)

def b64e(x):
    return base64.b64encode(x).decode("ascii")

def b64d(x):
    return base64.b64decode(x.encode("ascii"), validate=True)

def load_public_key(pem):
    try:
        key = serialization.load_pem_public_key(pem)
    except Exception as e:
        raise ValueError("Could not read the public-key PEM file.") from e
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("The uploaded key is not an RSA public key.")
    if key.key_size < 3072:
        raise ValueError("For this app, use an RSA key of at least 3072 bits.")
    return key

def load_private_key(pem, password):
    try:
        key = serialization.load_pem_private_key(
            pem, password=password.encode("utf-8") if password else None
        )
    except TypeError as e:
        raise ValueError("This private key requires a passphrase.") from e
    except Exception as e:
        raise ValueError("Private key could not be loaded. Check the file and passphrase.") from e
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("The uploaded key is not an RSA private key.")
    if key.key_size < 3072:
        raise ValueError("The private key must be at least 3072 bits.")
    return key

def encrypt_file(file_bytes, filename, public_key):
    if len(file_bytes) > MAX_FILE_SIZE:
        raise ValueError("This demo limits files to 1 GiB because Streamlit keeps data in memory.")

    # Hybrid encryption: RSA encrypts (wraps) a random AES key.
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_LEN)

    wrapped_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    header = {
        "format": "AFCE1",
        "version": 1,
        "key_algorithm": "RSA-OAEP-SHA256",
        "cipher": "AES-256-GCM",
        "rsa_bits": public_key.key_size,
        "wrapped_key": b64e(wrapped_key),
        "nonce": b64e(nonce),
        "filename": Path(filename).name,
        "original_size": len(file_bytes),
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode()
    ciphertext = AESGCM(aes_key).encrypt(nonce, file_bytes, header_bytes)

    out = MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes + ciphertext
    return out, header

def decrypt_file(container_bytes, private_key):
    stream = io.BytesIO(container_bytes)
    if stream.read(len(MAGIC)) != MAGIC:
        raise ValueError("This is not an AFCE1 encrypted file.")
    raw_len = stream.read(4)
    if len(raw_len) != 4:
        raise ValueError("Encrypted file is incomplete.")
    header_len = struct.unpack(">I", raw_len)[0]
    if header_len <= 0 or header_len > MAX_HEADER:
        raise ValueError("Invalid encrypted-file header.")
    header_bytes = stream.read(header_len)
    if len(header_bytes) != header_len:
        raise ValueError("Encrypted file header is truncated.")
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as e:
        raise ValueError("Encrypted-file metadata is invalid.") from e

    if header.get("format") != "AFCE1" or header.get("version") != 1:
        raise ValueError("Unsupported encrypted-file format.")
    if header.get("key_algorithm") != "RSA-OAEP-SHA256" or header.get("cipher") != "AES-256-GCM":
        raise ValueError("Unsupported cryptographic algorithms.")

    wrapped_key = b64d(header["wrapped_key"])
    nonce = b64d(header["nonce"])
    if len(nonce) != NONCE_LEN:
        raise ValueError("Invalid AES-GCM nonce.")
    if len(wrapped_key) != private_key.key_size // 8:
        raise ValueError("This private key does not match the encrypted file.")

    try:
        aes_key = private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception as e:
        raise ValueError("RSA key recovery failed. The private key may not match.") from e

    ciphertext = stream.read()
    if len(ciphertext) < 16:
        raise ValueError("Encrypted payload is missing or incomplete.")
    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, header_bytes)
    except InvalidTag as e:
        raise ValueError("AES-GCM authentication failed: the file was modified or corrupted.") from e

    if len(plaintext) != int(header.get("original_size", -1)):
        raise ValueError("Recovered file size does not match the metadata.")
    return plaintext, header

def human_size(n):
    x = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if x < 1024 or unit == "GB":
            return f"{int(x)} {unit}" if unit == "B" else f"{x:.2f} {unit}"
        x /= 1024
    return f"{x:.2f} GB"

with st.sidebar:
    st.header("⚙️ Cryptographic design")
    st.markdown("**Asymmetric:** RSA-OAEP with SHA-256")
    st.markdown("**Symmetric payload cipher:** AES-256-GCM")
    st.markdown("**Key size:** 3072 or 4096 bits")
    st.caption("RSA protects the randomly generated AES key. AES encrypts the file contents.")
    st.divider()
    st.caption("Private keys must be kept secret. Share only the public key.")

key_tab, enc_tab, dec_tab, learn_tab = st.tabs([
    "🗝️ Generate RSA keys", "🔒 Encrypt file", "🔓 Decrypt file", "📘 How it works"
])

with key_tab:
    st.subheader("Generate a public/private key pair")
    c1, c2 = st.columns(2)
    with c1:
        bits = st.selectbox("RSA key size", [3072, 4096], index=0)
    with c2:
        protect_private = st.checkbox("Protect private key with a passphrase", value=True)
    key_pass = ""
    key_pass_confirm = ""
    if protect_private:
        p1, p2 = st.columns(2)
        with p1:
            key_pass = st.text_input("Private-key passphrase", type="password", key="keypass")
        with p2:
            key_pass_confirm = st.text_input("Confirm passphrase", type="password", key="keypass2")

    if st.button("Generate RSA key pair", type="primary"):
        if protect_private and (len(key_pass) < 12 or key_pass != key_pass_confirm):
            st.error("Use a matching private-key passphrase of at least 12 characters.")
        else:
            with st.spinner(f"Generating RSA-{bits} keys..."):
                private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
                public_key = private_key.public_key()
                encryption = (
                    serialization.BestAvailableEncryption(key_pass.encode("utf-8"))
                    if protect_private else serialization.NoEncryption()
                )
                private_pem = private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=encryption,
                )
                public_pem = public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                st.session_state["rsa_public_pem"] = public_pem
                st.session_state["rsa_private_pem"] = private_pem
                st.success(f"RSA-{bits} key pair generated.")
    if "rsa_public_pem" in st.session_state:
        st.download_button("⬇️ Download public key (.pem)",
            st.session_state["rsa_public_pem"], "rsa_public_key.pem", "application/x-pem-file")
        st.download_button("⬇️ Download PRIVATE key (.pem) — keep secret",
            st.session_state["rsa_private_pem"], "rsa_private_key.pem", "application/x-pem-file")
        st.warning("Anyone can have your public key. Never share your private key or its passphrase.")

with enc_tab:
    st.subheader("Encrypt for a recipient")
    st.write("Select the recipient's **public key**. Only the matching private key can recover the AES key.")
    pub_upload = st.file_uploader("Upload recipient RSA public key (.pem)", type=["pem"], key="pub_upload")
    file_upload = st.file_uploader("Choose the file to encrypt", type=None, key="plain_upload")
    if file_upload:
        st.info(f"File: **{file_upload.name}** · {human_size(file_upload.size)}")
    if st.button("Encrypt file with public key", type="primary", disabled=not (pub_upload and file_upload)):
        try:
            public_key = load_public_key(pub_upload.getvalue())
            with st.spinner("Generating AES key, wrapping it with RSA, and encrypting file..."):
                encrypted, metadata = encrypt_file(file_upload.getvalue(), file_upload.name, public_key)
            st.session_state["asym_encrypted"] = encrypted
            st.session_state["asym_encrypted_name"] = file_upload.name + ".afce"
            st.session_state["asym_metadata"] = metadata
            st.success("File encrypted successfully.")
            a, b, c = st.columns(3)
            a.metric("Original file", human_size(file_upload.size))
            b.metric("Encrypted output", human_size(len(encrypted)))
            c.metric("RSA key size", f"{public_key.key_size} bits")
        except Exception as e:
            st.error(f"Encryption failed: {e}")
    if "asym_encrypted" in st.session_state:
        st.download_button("⬇️ Download encrypted file (.afce)",
            st.session_state["asym_encrypted"], st.session_state["asym_encrypted_name"],
            "application/octet-stream", type="primary")
        with st.expander("View non-secret metadata"):
            st.json(st.session_state["asym_metadata"])

with dec_tab:
    st.subheader("Decrypt with the matching private key")
    priv_upload = st.file_uploader("Upload recipient RSA private key (.pem)", type=["pem"], key="priv_upload")
    priv_pass = st.text_input("Private-key passphrase (leave blank if unprotected)", type="password")
    encrypted_upload = st.file_uploader("Upload encrypted .afce file", type=None, key="afce_upload")
    if encrypted_upload:
        st.info(f"Encrypted file: **{encrypted_upload.name}** · {human_size(encrypted_upload.size)}")
    if st.button("Decrypt file with private key", type="primary", disabled=not (priv_upload and encrypted_upload)):
        try:
            private_key = load_private_key(priv_upload.getvalue(), priv_pass)
            with st.spinner("Recovering AES key with RSA and verifying AES-GCM authentication..."):
                plaintext, metadata = decrypt_file(encrypted_upload.getvalue(), private_key)
            original_name = Path(metadata.get("filename", "decrypted_file")).name
            if not original_name or original_name in (".", ".."):
                original_name = "decrypted_file"
            st.session_state["asym_decrypted"] = plaintext
            st.session_state["asym_decrypted_name"] = original_name
            st.success("Decryption and authentication successful.")
            a, b = st.columns(2)
            a.metric("Recovered file size", human_size(len(plaintext)))
            b.metric("RSA key size", f"{private_key.key_size} bits")
        except Exception as e:
            st.session_state.pop("asym_decrypted", None)
            st.error(f"Decryption failed: {e}")
    if "asym_decrypted" in st.session_state:
        st.download_button("⬇️ Download decrypted original file",
            st.session_state["asym_decrypted"], st.session_state["asym_decrypted_name"],
            "application/octet-stream", type="primary")

with learn_tab:
    st.subheader("What makes this asymmetric?")
    st.markdown("""
    - The **recipient creates two keys**: a public key and a private key.
    - The sender encrypts the file using a newly generated random AES-256 key.
    - The sender encrypts (wraps) that AES key using the recipient's **RSA public key** and RSA-OAEP-SHA256.
    - The recipient uses their matching **RSA private key** to recover the AES key.
    - AES-256-GCM then decrypts the file and verifies that the ciphertext and authenticated metadata were not changed.

    **Important distinction:** This is hybrid encryption. RSA is the asymmetric part; AES is the symmetric part. RSA is not used to encrypt the entire file directly because RSA can only process small messages and is inefficient for bulk data.
    """)
    st.code("Sender: file -> random AES key -> AES-256-GCM -> encrypted file\n"
            "        random AES key -> RSA public key -> encrypted AES key\n\n"
            "Receiver: encrypted AES key -> RSA private key -> original AES key\n"
            "          encrypted file + AES key -> AES-GCM verify/decrypt -> original file",
            language="text")
    st.warning("This app uses RSA-OAEP for confidentiality, not digital signatures or sender identity verification. Anyone with the recipient's public key can encrypt a file for that recipient. This is an educational demo, not a security-audited product. Streamlit processes files in server memory; use a trusted private deployment for sensitive data and keep backups.")

st.divider()
st.caption("Asymmetric File Crypto Lab · RSA-OAEP-SHA256 + AES-256-GCM · Educational implementation")
